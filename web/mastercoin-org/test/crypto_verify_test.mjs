import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { createHash, webcrypto } from "node:crypto";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, "..", "public");

const cryptoVerifySrc = fs.readFileSync(path.join(PUBLIC_DIR, "crypto-verify.js"), "utf8");
const awardViewerSrc = fs.readFileSync(path.join(PUBLIC_DIR, "contributors/awards/award-viewer.js"), "utf8");
const awardHtml = fs.readFileSync(path.join(PUBLIC_DIR, "contributors/awards/2027-001-alexis/index.html"), "utf8");
const contributorsCss = fs.readFileSync(path.join(PUBLIC_DIR, "contributors.css"), "utf8");
const securityHtml = fs.readFileSync(path.join(PUBLIC_DIR, "security.html"), "utf8");
const securityVerifyJs = fs.readFileSync(path.join(PUBLIC_DIR, "security-verify.js"), "utf8");
const securityVerifyCss = fs.readFileSync(path.join(PUBLIC_DIR, "security-verify.css"), "utf8");

// Load crypto-verify.js in a clean VM context (matching browser <script> global execution)
function loadCryptoVerify() {
  const sandbox = {
    crypto: webcrypto,
    TextDecoder,
    TextEncoder,
    Uint8Array,
    Int16Array,
    Uint32Array,
    DataView,
    BigInt,
    Date,
    Math,
    Error,
    Number,
    String,
    Array,
    RegExp,
    parseInt
  };
  sandbox.globalThis = sandbox;
  sandbox.window = sandbox;
  vm.runInNewContext(cryptoVerifySrc, sandbox, { filename: "crypto-verify.js" });
  return sandbox.MastercoinCryptoVerify;
}

const M = loadCryptoVerify();

const PUB_UPDATES = fs.readFileSync(path.join(PUBLIC_DIR, "pgp-updates.asc"), "utf8");
const PUB_RELEASE = fs.readFileSync(path.join(PUBLIC_DIR, "pgp-release.asc"), "utf8");
const AWARD_DIR = path.join(PUBLIC_DIR, "contributors/awards/2027-001-alexis");
const AWARD_JSON = new Uint8Array(fs.readFileSync(path.join(AWARD_DIR, "alexis-award-record.json")));
const AWARD_ASC = fs.readFileSync(path.join(AWARD_DIR, "alexis-award-record.json.asc"), "utf8");
const AWARD_OTS = new Uint8Array(fs.readFileSync(path.join(AWARD_DIR, "alexis-award-record.json.ots")));
const UPD002_MD_PATH = path.join(PUBLIC_DIR, "updates/002-phases-0-2-complete.md");
const UPD002_ASC_PATH = path.join(PUBLIC_DIR, "updates/002-phases-0-2-complete.asc");

const EXPECTED_UPDATES_FPR = "1507464E056535359A5AB43F3A9BF5AC2D3312B6";
const EXPECTED_RELEASE_FPR = "5E2BCEFBED00B4FE2F58062811C96EA594D5694D";
const EXPECTED_AWARD_SHA = "7b715cca14127aabc232ac35fdf6ca57dd020a9d708a816c2af094677e47d4a9";
const EXPECTED_BTC_HEIGHT = 982651;
const EXPECTED_MERKLE_ROOT = "95e24ef4ff2889bff016d2159ea58c6437e92ca96a910a16f3791ce3395efecb";

function encodeBase64(bytes) {
  return Buffer.from(bytes).toString("base64");
}

function wrapArmor(type, rawBytes, crcOverride) {
  const b64 = encodeBase64(rawBytes);
  const lines = [];
  for (let i = 0; i < b64.length; i += 64) lines.push(b64.slice(i, i + 64));
  const crc = crcOverride !== undefined ? crcOverride : M.crc24(rawBytes);
  const crcBytes = new Uint8Array([(crc >> 16) & 0xff, (crc >> 8) & 0xff, crc & 0xff]);
  return [
    `-----BEGIN PGP ${type}-----`,
    "",
    ...lines,
    `=${encodeBase64(crcBytes)}`,
    `-----END PGP ${type}-----`,
    ""
  ].join("\n");
}

test("pure-JS SHA-1 and RIPEMD-160 match standard vectors and parse official fingerprints", () => {
  assert.equal(M.toHex(M.sha1Bytes(new Uint8Array(0))), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
  assert.equal(M.toHex(M.sha1Bytes(M.encodeUtf8("abc"))), "a9993e364706816aba3e25717850c26c9cd0d89d");
  assert.equal(M.toHex(M.ripemd160Bytes(new Uint8Array(0))), "9c1185a5c5e9fc54612808977ee8f548b2258d31");
  assert.equal(M.toHex(M.ripemd160Bytes(M.encodeUtf8("abc"))), "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc");

  const updKeys = M.parsePublicKeys(PUB_UPDATES);
  assert.equal(updKeys.length, 1);
  assert.equal(updKeys[0].algo, 22);
  assert.equal(updKeys[0].fingerprint, EXPECTED_UPDATES_FPR);
  assert.equal(updKeys[0].keyId, "3A9BF5AC2D3312B6");

  const relKeys = M.parsePublicKeys(PUB_RELEASE);
  assert.ok(relKeys.length >= 2);
  assert.equal(relKeys[0].algo, 22);
  assert.equal(relKeys[0].fingerprint, EXPECTED_RELEASE_FPR);
  assert.equal(relKeys[1].isSubkey, true);
  assert.equal(relKeys[1].algo, 18);
});

test("real Award 2027-001 JSON verifies against detached Ed25519 signature and pgp-updates.asc", async () => {
  const res = await M.verifyDetachedPgp(AWARD_JSON, AWARD_ASC, PUB_UPDATES);
  assert.equal(res.ok, true, res.error);
  assert.equal(res.fingerprint, EXPECTED_UPDATES_FPR);
  assert.equal(res.keyId, "3A9BF5AC2D3312B6");
  assert.equal(res.hashAlgo, "SHA-512");
  assert.equal(res.sigTypeName, "binary");
  assert.equal(res.createdIso, "2027-01-01 17:24:28 UTC");
  assert.equal(res.userId, "Antony Vo <antonyvo@mastercoin.org>");
});

test("real Updates #002 markdown verifies against detached Ed25519 signature and pgp-updates.asc", async () => {
  assert.ok(fs.existsSync(UPD002_MD_PATH), "expected 002-phases-0-2-complete.md");
  assert.ok(fs.existsSync(UPD002_ASC_PATH), "expected 002-phases-0-2-complete.asc");
  const mdBytes = new Uint8Array(fs.readFileSync(UPD002_MD_PATH));
  const ascText = fs.readFileSync(UPD002_ASC_PATH, "utf8");
  const res = await M.verifyDetachedPgp(mdBytes, ascText, PUB_UPDATES);
  assert.equal(res.ok, true, res.error);
  assert.equal(res.fingerprint, EXPECTED_UPDATES_FPR);
  assert.equal(res.hashAlgo, "SHA-512");
});

test("real Award 2027-001 OTS proof traces cleanly to Bitcoin #982,651 Merkle root", async () => {
  const shaHex = createHash("sha256").update(AWARD_JSON).digest("hex");
  assert.equal(shaHex, EXPECTED_AWARD_SHA);
  const trace = await M.traceOtsProof(AWARD_OTS, M.fromHex(shaHex));
  assert.equal(trace.ok, true, trace.error);
  assert.equal(trace.fileDigestHex, EXPECTED_AWARD_SHA);
  assert.equal(trace.btcHeight, EXPECTED_BTC_HEIGHT);
  assert.equal(trace.merkleRootHex, EXPECTED_MERKLE_ROOT);
  assert.equal(trace.btcPaths.length, 2);
  assert.equal(trace.pendingPaths.length, 2);
  assert.ok(trace.steps.length >= 80);
  assert.ok(trace.steps.some((s) => s.op === "SHA-256"));
  assert.ok(trace.steps.some((s) => s.op === "APPEND"));
  assert.ok(trace.steps.some((s) => s.op === "PREPEND"));
  assert.equal(trace.btcPaths[1].merkleRootHex, EXPECTED_MERKLE_ROOT);
  assert.equal(trace.btcPaths[1].height, EXPECTED_BTC_HEIGHT);
});

test("traceOtsProof supports REVERSE, HEXLIFY, SHA-1, and RIPEMD-160 ops", async () => {
  const magic = M.fromHex("004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e89294");
  const leaf = await M.sha256Bytes(M.encodeUtf8("hello"));
  // Build proof: v1, OP_SHA256, leaf, OP_REVERSE, OP_HEXLIFY, OP_SHA1, OP_RIPEMD160, ATT pending("https://a.test")
  const attTag = M.fromHex("83dfe30d2ef90c8e");
  const uriBytes = M.encodeUtf8("cal");
  const payload = M.concatBytes(new Uint8Array([uriBytes.length]), uriBytes);
  const proof = M.concatBytes(
    magic,
    new Uint8Array([0x01, 0x08]),
    leaf,
    new Uint8Array([0xf2, 0xf3, 0x02, 0x03, 0x00]),
    attTag,
    new Uint8Array([payload.length]),
    payload
  );
  const trace = await M.traceOtsProof(proof, leaf);
  assert.equal(trace.ok, true, trace.error);
  assert.deepEqual(Array.from(trace.steps.map((s) => s.op)), ["REVERSE", "HEXLIFY", "SHA-1", "RIPEMD-160"]);
  const rev = new Uint8Array(leaf).reverse();
  const hexBytes = M.encodeUtf8(M.toHex(rev));
  const expectedFinal = M.toHex(M.ripemd160Bytes(M.sha1Bytes(hexBytes)));
  assert.equal(trace.pendingPaths[0].rawDigestHex, expectedFinal);
  assert.equal(trace.pendingPaths.length, 1);
  assert.equal(trace.pendingPaths[0].uri, "cal");
});

test("negative: 1-byte flip in message fails closed", async () => {
  const tampered = new Uint8Array(AWARD_JSON);
  tampered[10] ^= 0x01;
  const res = await M.verifyDetachedPgp(tampered, AWARD_ASC, PUB_UPDATES);
  assert.equal(res.ok, false);
});

test("negative: 1-byte flip in Ed25519 signature bytes fails closed", async () => {
  const armor = M.parseArmor(AWARD_ASC);
  const raw = new Uint8Array(armor.data);
  raw[raw.length - 5] ^= 0x01;
  const tamperedAsc = wrapArmor("SIGNATURE", raw);
  const res = await M.verifyDetachedPgp(AWARD_JSON, tamperedAsc, PUB_UPDATES);
  assert.equal(res.ok, false);
});

test("negative: wrong key (pgp-release.asc vs pgp-updates.asc) fails closed", async () => {
  const res = await M.verifyDetachedPgp(AWARD_JSON, AWARD_ASC, PUB_RELEASE);
  assert.equal(res.ok, false);
  assert.match(res.error, /fingerprint mismatch/i);
});

test("negative: corrupted CRC-24 armor fails closed", async () => {
  const badCrcAsc = AWARD_ASC.replace(/=[A-Za-z0-9+/]{4}/, "=AAAA");
  const res = await M.verifyDetachedPgp(AWARD_JSON, badCrcAsc, PUB_UPDATES);
  assert.equal(res.ok, false);
  assert.match(res.error, /CRC-24/i);
});

test("negative: non-canonical Ed25519 S >= L fails closed (direct and via PGP armor)", async () => {
  const L = (1n << 252n) + 27742317777372353535851937790883648493n;
  const sig = M.parseDetachedSignature(AWARD_ASC);
  const origSBytes = sig.sig64.subarray(32, 64);
  let origS = 0n;
  for (let i = 31; i >= 0; i--) origS = (origS << 8n) | BigInt(origSBytes[i]);
  const malleableS = origS + L;
  assert.ok(malleableS < (1n << 256n));
  const malleableSBytes = new Uint8Array(32);
  let tmp = malleableS;
  for (let i = 0; i < 32; i++) {
    malleableSBytes[i] = Number(tmp & 0xffn);
    tmp >>= 8n;
  }

  // Direct ed25519Verify rejects S >= L
  const pubKey = M.parsePublicKeys(PUB_UPDATES)[0].pubkeyBytes;
  const forged64 = M.concatBytes(sig.sig64.subarray(0, 32), malleableSBytes);
  const verifiedDirect = await M.ed25519Verify(forged64, M.fromHex("00"), pubKey);
  assert.equal(verifiedDirect, false);

  // Via OpenPGP packet with malleable S MPI (leading zeros trimmed if any, 32 bytes LE)
  const armor = M.parseArmor(AWARD_ASC);
  const pkt = M.parsePackets(armor.data)[0];
  // Original S MPI is the last 34 bytes (2-byte bitLen + 32-byte value) in AWARD_ASC
  const bodyPrefix = pkt.body.subarray(0, pkt.body.length - 34);
  // Compute big-endian MPI value for malleableSBytes (strip leading zero bytes)
  let start = 0;
  while (start < malleableSBytes.length && malleableSBytes[start] === 0) start++;
  const sTrim = malleableSBytes.subarray(start);
  let bitLen = 0;
  if (sTrim.length > 0) {
    bitLen = (sTrim.length - 1) * 8 + (32 - Math.clz32(sTrim[0]));
  }
  const newBody = M.concatBytes(bodyPrefix, new Uint8Array([(bitLen >> 8) & 0xff, bitLen & 0xff]), sTrim);
  const forgedHdr = new Uint8Array([0x89, (newBody.length >> 8) & 0xff, newBody.length & 0xff]);
  const forgedAsc = wrapArmor("SIGNATURE", M.concatBytes(forgedHdr, newBody));
  const res = await M.verifyDetachedPgp(AWARD_JSON, forgedAsc, PUB_UPDATES);
  assert.equal(res.ok, false);
  assert.match(res.error, /Ed25519 signature verification failed/i);
});

test("negative: oversized Ed25519 MPI (> 32 bytes) fails closed", async () => {
  const armor = M.parseArmor(AWARD_ASC);
  const pkt = M.parsePackets(armor.data)[0];
  const bodyPrefix = pkt.body.subarray(0, pkt.body.length - 34);
  const oversized = new Uint8Array(33);
  oversized[0] = 0x01;
  const bitLen = 257;
  const newBody = M.concatBytes(bodyPrefix, new Uint8Array([(bitLen >> 8) & 0xff, bitLen & 0xff]), oversized);
  const forgedHdr = new Uint8Array([0x89, (newBody.length >> 8) & 0xff, newBody.length & 0xff]);
  const forgedAsc = wrapArmor("SIGNATURE", M.concatBytes(forgedHdr, newBody));
  const res = await M.verifyDetachedPgp(AWARD_JSON, forgedAsc, PUB_UPDATES);
  assert.equal(res.ok, false);
  assert.match(res.error, /Oversized/i);
});

test("negative: 1-byte flip in OTS proof fails closed", async () => {
  const tamperedLeaf = new Uint8Array(AWARD_OTS);
  tamperedLeaf[35] ^= 0x01;
  const res1 = await M.traceOtsProof(tamperedLeaf, M.fromHex(EXPECTED_AWARD_SHA));
  assert.equal(res1.ok, false);

  const tamperedMagic = new Uint8Array(AWARD_OTS);
  tamperedMagic[1] ^= 0x01;
  const res2 = await M.traceOtsProof(tamperedMagic, M.fromHex(EXPECTED_AWARD_SHA));
  assert.equal(res2.ok, false);

  const trailingByte = M.concatBytes(AWARD_OTS, new Uint8Array([0x00]));
  const res3 = await M.traceOtsProof(trailingByte, M.fromHex(EXPECTED_AWARD_SHA));
  assert.equal(res3.ok, false);
  assert.match(res3.error, /Trailing/i);

  const tamperedOp = new Uint8Array(AWARD_OTS);
  tamperedOp[AWARD_OTS.length - 50] ^= 0x01;
  const res4 = await M.traceOtsProof(tamperedOp, M.fromHex(EXPECTED_AWARD_SHA));
  // Either fails parsing OR produces a different Merkle root!
  assert.ok(!res4.ok || res4.merkleRootHex !== EXPECTED_MERKLE_ROOT);
});

test("strict CSP, zero inline scripts/styles, zero DOM sinks, and zero https?:// in crypto/award JS", () => {
  // Forbidden patterns in JS
  const jsForbidden = /\.innerHTML\b|\.outerHTML\b|insertAdjacentHTML|document\.write\b|\beval\s*\(|new\s+Function\b|\.style\./;
  for (const [name, src] of [
    ["crypto-verify.js", cryptoVerifySrc],
    ["award-viewer.js", awardViewerSrc],
    ["security-verify.js", securityVerifyJs]
  ]) {
    assert.doesNotMatch(src, jsForbidden, name + " contains forbidden DOM/eval/style sink");
    assert.doesNotMatch(src, /https?:\/\//, name + " must not contain https?:// strings");
  }

  // HTML CSP checks
  for (const [name, html] of [
    ["2027-001-alexis/index.html", awardHtml],
    ["security.html", securityHtml]
  ]) {
    assert.match(html, /http-equiv="Content-Security-Policy"/i, name);
    assert.match(html, /default-src 'self'/, name);
    assert.match(html, /script-src 'self'/, name);
    assert.match(html, /style-src 'self'/, name);
    assert.doesNotMatch(html, /unsafe-inline/i, name);
    assert.doesNotMatch(html, /<style\b/i, name);
    assert.doesNotMatch(html, /\sstyle\s*=/i, name);
    assert.doesNotMatch(html, /\son[a-z]+\s*=/i, name);
    assert.doesNotMatch(html, /<script(?![^>]*\bsrc="\/)[^>]*>/i, name);
  }

  // CSS checks
  for (const [name, css] of [
    ["contributors.css", contributorsCss],
    ["security-verify.css", securityVerifyCss]
  ]) {
    assert.doesNotMatch(css, /@import\b/i, name);
    assert.doesNotMatch(css, /url\(\s*['"]?https?:/i, name);
  }

  // Wiring checks
  assert.ok(awardHtml.includes('src="/crypto-verify.js?v=20270102a"'));
  assert.ok(awardHtml.includes('id="merkle-explorer"'));
  assert.ok(awardHtml.includes('id="verify-pgp-status"'));
  assert.ok(securityHtml.includes('id="local-verifier"'));
  assert.ok(securityHtml.includes('id="lv-preset-award"'));
  assert.ok(securityHtml.includes('id="lv-preset-updates"'));
  assert.ok(securityHtml.includes('src="/crypto-verify.js?v=20270102a"'));
  assert.ok(securityHtml.includes('src="/security-verify.js?v=20270102a"'));
  assert.ok(securityHtml.includes('href="/security-verify.css?v=20270102a"'));
});
