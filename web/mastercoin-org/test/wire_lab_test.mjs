import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, "..", "public");
const require = createRequire(import.meta.url);
const lab = require(path.join(PUBLIC_DIR, "wire-lab.js"));

const EXPECTED_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'";

const SPEC_PK_LIMBS = [11, 22, 33, 44, 55, 66, 77, 88];
const SPEC_PQ_ROOT = "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f";

test("globalThis.MastercoinWireLab is exposed alongside module.exports", () => {
  assert.ok(globalThis.MastercoinWireLab);
  assert.equal(globalThis.MastercoinWireLab.decodeUnifiedAddress, lab.decodeUnifiedAddress);
  assert.equal(globalThis.MastercoinWireLab.encodeClassCPayload, lab.encodeClassCPayload);
  assert.equal(globalThis.MastercoinWireLab.selectReferenceOutput, lab.selectReferenceOutput);
});

test("all 4 spec §6.1 unified msc1/smsc1 golden vectors decode & re-encode byte-for-byte", () => {
  const expected = {
    V0_MAINNET: {
      addr: "msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9srhmfr6",
      network: "mainnet",
      version: 0,
      len: 63,
      payloadLen: 33
    },
    V0_SIGNET: {
      addr: "smsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9swf7tvu",
      network: "signet",
      version: 0,
      len: 64,
      payloadLen: 33
    },
    V1_MAINNET: {
      addr: "msc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9ul680km",
      network: "mainnet",
      version: 1,
      len: 116,
      payloadLen: 66
    },
    V1_SIGNET: {
      addr: "smsc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9u0hpdln",
      network: "signet",
      version: 1,
      len: 117,
      payloadLen: 66
    }
  };

  for (const [key, spec] of Object.entries(expected)) {
    assert.equal(lab.UNIFIED_GOLDEN_VECTORS[key].address, spec.addr);
    assert.equal(spec.addr.length, spec.len);

    const dec = lab.decodeUnifiedAddress(spec.addr);
    assert.equal(dec.ok, true, `${key} decode failed: ${dec.error}`);
    assert.equal(dec.network, spec.network);
    assert.equal(dec.version, spec.version);
    assert.equal(dec.payloadBytes.length, spec.payloadLen);
    assert.deepEqual(dec.limbs, SPEC_PK_LIMBS);
    assert.equal(dec.polymod, lab.BECH32M_CONST);

    // Uppercase BIP-350 QR parity
    const upperDec = lab.decodeUnifiedAddress(spec.addr.toUpperCase());
    assert.equal(upperDec.ok, true);
    assert.equal(upperDec.payloadHex, dec.payloadHex);

    const reenc = lab.encodeUnifiedAddress({
      network: dec.network,
      version: dec.version,
      pkHashBytes: dec.pkHashBytes,
      mcqrScheme: dec.mcqrScheme ?? undefined,
      mcqrPqRootBytes: dec.mcqrPqRootBytes ?? undefined
    });
    assert.equal(reenc.ok, true, `${key} re-encode failed: ${reenc.error}`);
    assert.equal(reenc.address, spec.addr);
    assert.equal(reenc.payloadHex, dec.payloadHex);

    if (spec.version === 1) {
      assert.equal(dec.mcqrScheme, 1);
      assert.equal(dec.mcqrSchemeName, "HashMerkleWotsSha256");
      assert.equal(dec.mcqrPqRootHex, SPEC_PQ_ROOT);
    }
  }
});

test("unified msc1 rejects 1-char mutation, BabyBear >= P, zero pk_hash, and unknown mcqr_scheme", () => {
  const v0 = lab.UNIFIED_GOLDEN_VECTORS.V0_MAINNET.address;
  for (let i = 4; i < v0.length; i++) {
    const mutated = lab.flipBech32CharAt(v0, i);
    assert.notEqual(mutated, v0);
    const res = lab.decodeUnifiedAddress(mutated);
    assert.equal(res.ok, false, `mutation at ${i} should fail`);
    assert.equal(res.code, "InvalidChecksum", `mutation at ${i} expected InvalidChecksum, got ${res.code}`);
  }

  // Plain BIP-173 Bech32 checksum rejected
  const plainBech32 = "msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sktt9xc";
  const pbRes = lab.decodeUnifiedAddress(plainBech32);
  assert.equal(pbRes.ok, false);
  assert.equal(pbRes.code, "InvalidChecksum");
  assert.equal(pbRes.isPlainBech32, true);

  // Cross-network Signet on Mainnet fails closed
  const crossRes = lab.decodeUnifiedAddressFor("mainnet", lab.UNIFIED_GOLDEN_VECTORS.V0_SIGNET.address);
  assert.equal(crossRes.ok, false);
  assert.equal(crossRes.code, "WrongNetwork");

  // BabyBear limb >= 0x78000001 rejected on encode AND decode
  const badLimbEnc = lab.encodeUnifiedAddress({
    network: "mainnet",
    version: 0,
    limbs: [0x78000001, 22, 33, 44, 55, 66, 77, 88]
  });
  assert.equal(badLimbEnc.ok, false);
  assert.equal(badLimbEnc.code, "NonCanonicalDigest");

  const badLimbDec = lab.decodeUnifiedAddress("smsc1qpuqqqqpqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9swxmux3");
  assert.equal(badLimbDec.ok, false);
  assert.equal(badLimbDec.code, "NonCanonicalDigest");

  // All-zero pk_hash rejected on encode AND decode
  const zeroPkEnc = lab.encodeUnifiedAddress({
    network: "mainnet",
    version: 0,
    limbs: [0, 0, 0, 0, 0, 0, 0, 0]
  });
  assert.equal(zeroPkEnc.ok, false);
  assert.equal(zeroPkEnc.code, "ZeroPkHash");

  const zeroPkDec = lab.decodeUnifiedAddress("msc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq09pgzh");
  assert.equal(zeroPkDec.ok, false);
  assert.equal(zeroPkDec.code, "ZeroPkHash");

  // Unknown mcqr_scheme rejected on encode AND decode
  const badSchemeEnc = lab.encodeUnifiedAddress({
    network: "mainnet",
    version: 1,
    limbs: SPEC_PK_LIMBS,
    mcqrScheme: 4,
    mcqrPqRootHex: SPEC_PQ_ROOT
  });
  assert.equal(badSchemeEnc.ok, false);
  assert.equal(badSchemeEnc.code, "UnsupportedMcqrScheme");

  const badSchemeDec00 = lab.decodeUnifiedAddress(
    "msc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqqszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9uzdycsu"
  );
  assert.equal(badSchemeDec00.ok, false);
  assert.equal(badSchemeDec00.code, "UnsupportedMcqrScheme");

  const badSchemeDec04 = lab.decodeUnifiedAddress(
    "msc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9spqszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9uax5adz"
  );
  assert.equal(badSchemeDec04.ok, false);
  assert.equal(badSchemeDec04.code, "UnsupportedMcqrScheme");
});

test("all golden Class C payloads (0, 0v1, 7, 10, 11, 12, 14) round-trip with BigInt precision", () => {
  const vectors = [
    ["00000000000000010000000005f5e100", "simple_send_v0", 16, false],
    ["00010000000000010000000002faf08000000006", "simple_send_v1", 20, true],
    ["000000070000000101010000000005f5e100", "send_to_many", 18, false],
    ["0000000a020000009000", "savings_mark", 10, true],
    ["0000000b0200946cb2e08075bcbaf157e47bcb67eb2b2339d242", "savings_compromised", 26, true],
    ["0000000b01000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "savings_compromised", 37, true],
    ["0000000b03000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "savings_compromised", 37, true],
    ["0000000c0000001f0000000005f5e10000000090000003f0", "rate_limit_mark", 24, true],
    ["0000000e0000001f", "rate_limit_remove", 8, true]
  ];

  for (const [hex, kind, rawLen, parked] of vectors) {
    const dec = lab.decodeClassCPayload(hex);
    assert.equal(dec.ok, true, `decode ${kind} (${hex}) failed: ${dec.error}`);
    assert.equal(dec.kind, kind);
    assert.equal(dec.rawLength, rawLen);
    assert.equal(dec.rawHex, hex);
    assert.equal(dec.parked, parked);
    assert.equal(dec.fitsRelay, true);
    assert.ok(dec.scriptHex.startsWith("6a"));
    assert.ok(dec.scriptHex.includes("6f6d6e69"));

    // Round-trip through full OP_RETURN script framing
    const fromScript = lab.decodeClassCPayload(dec.scriptHex);
    assert.equal(fromScript.ok, true);
    assert.equal(fromScript.wasFramed, true);
    assert.equal(fromScript.rawHex, hex);

    // Round-trip encode -> decode from structured fields
    const enc = lab.encodeClassCPayload(dec.fields);
    assert.equal(enc.ok, true, `encode ${kind} failed: ${enc.error}`);
    assert.equal(enc.rawHex, hex);
  }

  // Exact BigInt u64 precision above Number.MAX_SAFE_INTEGER (2^53 - 1)
  const bigAmt = 9223372036854775807n; // i64::MAX
  const bigEnc = lab.encodeClassCPayload({ kind: "simple_send_v0", propertyId: 1, amount: bigAmt });
  assert.equal(bigEnc.ok, true);
  assert.equal(bigEnc.fields.amount, bigAmt);
  assert.equal(lab.decodeClassCPayload(bigEnc.rawHex).fields.amount, bigAmt);

  // Type 11 clawback reverses RPC display txid into internal wire order
  const display = "1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100";
  const internal = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
  const claw = lab.encodeClassCPayload({ kind: "savings_compromised", subaction: 1, displayTxidHex: display });
  assert.equal(claw.ok, true);
  assert.equal(claw.rawHex, "0000000b01" + internal);
  assert.equal(claw.fields.displayTxidHex, display);
});

test("Class C 83-byte OP_RETURN relay ceiling (Type 7: 7 entries fit via OP_PUSHDATA1, 8 exceed)", () => {
  const mkEntries = (n) =>
    Array.from({ length: n }, (_, i) => ({ vout: i + 1, amount: 100000000n }));

  const fit7 = lab.encodeClassCPayload({ kind: "send_to_many", propertyId: 1, outputs: mkEntries(7) });
  assert.equal(fit7.ok, true);
  assert.equal(fit7.rawLength, 72); // 9 + 7*9
  assert.equal(fit7.pushedLength, 76); // 4 ("omni") + 72 (> 75 => OP_PUSHDATA1 0x4c 0x4c)
  assert.equal(fit7.scriptLength, 79); // 1 (6a) + 2 (4c 4c) + 76
  assert.ok(fit7.scriptHex.startsWith("6a4c4c6f6d6e69"));
  assert.equal(fit7.fitsRelay, true);
  assert.equal(fit7.relayMargin, 4);

  const over8 = lab.encodeClassCPayload({ kind: "send_to_many", propertyId: 1, outputs: mkEntries(8) });
  assert.equal(over8.ok, true);
  assert.equal(over8.rawLength, 81); // 9 + 8*9
  assert.equal(over8.pushedLength, 85); // 4 + 81 => OP_PUSHDATA1 0x4c 0x55
  assert.equal(over8.scriptLength, 88); // 1 (6a) + 2 (4c 55) + 85
  assert.ok(over8.scriptHex.startsWith("6a4c556f6d6e69"));
  assert.equal(over8.fitsRelay, false);
  assert.equal(over8.relayMargin, -5);
});

test("Class C reference output router skips OP_RETURN and Exodus and catches change-last misroute", () => {
  const safeOutputs = [
    { id: "op", kind: "op_return", label: "OP_RETURN", address: "NULL_DATA", sats: 0, enabled: true },
    { id: "ch", kind: "change", label: "BTC Change", address: "bc1qchange", sats: 145000, enabled: true },
    { id: "rc", kind: "recipient", label: "Recipient", address: "bc1qrecip", sats: 546, enabled: true },
    { id: "ex", kind: "exodus", label: "Exodus", address: lab.EXODUS_MAINNET, sats: 546, enabled: true }
  ];
  const safe = lab.selectReferenceOutput(safeOutputs);
  assert.equal(safe.selected.id, "rc");
  assert.equal(safe.selected.vout, 2);
  assert.equal(safe.misrouted, false);
  assert.equal(safe.warning, null);

  // Move BTC Change below Recipient => silent misroute!
  const buggyOutputs = [safeOutputs[0], safeOutputs[2], safeOutputs[1], safeOutputs[3]];
  const buggy = lab.selectReferenceOutput(buggyOutputs);
  assert.equal(buggy.selected.id, "ch");
  assert.equal(buggy.selected.vout, 2);
  assert.equal(buggy.misrouted, true);
  assert.match(buggy.warning, /Silent misroute/i);

  // Testnet Exodus address is also skipped even when placed last
  const testnetExodus = [
    safeOutputs[0],
    safeOutputs[2],
    { id: "tex", kind: "other", label: "Testnet Exodus", address: lab.EXODUS_TESTNET, sats: 546, enabled: true }
  ];
  const tRes = lab.selectReferenceOutput(testnetExodus);
  assert.equal(tRes.selected.id, "rc");
  assert.equal(tRes.misrouted, false);
});

test("lab.html, lab.css, and wire-lab.js enforce strict CSP, metadata, and zero unsafe sinks", () => {
  const html = fs.readFileSync(path.join(PUBLIC_DIR, "lab.html"), "utf8");
  const css = fs.readFileSync(path.join(PUBLIC_DIR, "lab.css"), "utf8");
  const js = fs.readFileSync(path.join(PUBLIC_DIR, "wire-lab.js"), "utf8");

  // Strict CSP meta + SEO / social tags
  assert.ok(html.includes(`content="${EXPECTED_CSP}"`), "exact CSP meta required");
  assert.ok(html.includes('<link rel="canonical" href="https://mastercoin.org/lab.html" />'));
  assert.ok(html.includes('property="og:title"'));
  assert.ok(html.includes('property="og:description"'));
  assert.ok(html.includes('property="og:url" content="https://mastercoin.org/lab.html"'));
  assert.ok(html.includes('property="og:image" content="https://mastercoin.org/og/default.png"'));
  assert.ok(html.includes('name="twitter:card" content="summary_large_image"'));

  // Required asset versions & no premature links to /swarm.html or /vault-sim.html
  assert.ok(html.includes('src="/theme-init.js"'));
  assert.ok(html.includes('href="/styles.css?v=20270102e"'));
  assert.ok(html.includes('href="/lab.css?v=20270102a"'));
  assert.ok(html.includes('src="/updates/theme.js?v=20270102c"'));
  assert.ok(html.includes('src="/ux.js?v=20270102e"'));
  assert.ok(html.includes('<script src="/wire-lab.js?v=20270102a" defer></script>'));
  assert.equal(html.includes("swarm.html"), false);
  assert.equal(html.includes("vault-sim.html"), false);
  assert.ok(html.includes("footer-social"));

  // Zero inline styles/scripts/handlers
  assert.equal(/<style[\s>]/i.test(html), false, "no <style> tags allowed");
  assert.equal(/\sstyle\s*=/i.test(html), false, "no style= attributes allowed");
  assert.equal(/\son[a-z]+\s*=/i.test(html), false, "no on*= attributes allowed");
  const scriptTags = html.match(/<script\b[^>]*>([\s\S]*?)<\/script>/gi) || [];
  assert.ok(scriptTags.length >= 4);
  for (const tag of scriptTags) {
    assert.match(tag, /<script\b[^>]*\bsrc="\/[^"]+"/i, "all scripts must be same-origin external");
    const body = tag.replace(/^<script\b[^>]*>/i, "").replace(/<\/script>$/i, "").trim();
    assert.equal(body, "", "no inline script bodies allowed");
  }

  // Zero external URLs in CSS/JS
  assert.equal(/https?:\/\//i.test(css), false, "no external URLs in lab.css");
  assert.equal(/https?:\/\//i.test(js), false, "no external URLs in wire-lab.js");
  assert.equal(/\bfetch\s*\(/i.test(js), false, "no fetch() calls in wire-lab.js");
  assert.equal(/XMLHttpRequest/i.test(js), false, "no XHR calls in wire-lab.js");

  // Zero unsafe DOM sinks or element style mutations
  for (const bad of [".innerHTML", ".outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", ".style."]) {
    assert.equal(js.includes(bad), false, `wire-lab.js must not contain ${bad}`);
  }
});
