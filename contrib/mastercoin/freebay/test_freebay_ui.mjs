import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const app = require("./app.js");
const jsSource = fs.readFileSync(new URL("./app.js", import.meta.url), "utf8");
const htmlSource = fs.readFileSync(new URL("./index.html", import.meta.url), "utf8");

const TEST_SELLER_PK = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const TEST_ARBITER_PK = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
const TEST_DER_SIG =
  "30440220" + "11".repeat(32) + "0220" + "22".repeat(32);

test("BigInt 8-decimal atomic math is exact and enforces 1..=MAX_ATOMIC", () => {
  assert.equal(app.parseAtomic("1.00000000"), 100000000n);
  assert.equal(app.parseAtomic("0.00000001"), 1n);
  assert.equal(app.parseAtomic("12.34000000"), 1234000000n);
  assert.equal(app.parseAtomic("92233720368.54775807"), 9223372036854775807n);
  assert.equal(app.formatAtomic(1n), "0.00000001");
  assert.equal(app.formatAtomic(app.parseAtomic("0.1") + app.parseAtomic("0.2")), "0.30000000");
  // Out of bounds & malformed rejected
  assert.throws(() => app.parseAtomic("0"));
  assert.throws(() => app.parseAtomic("0.00000000"));
  assert.throws(() => app.parseAtomic("92233720368.54775808")); // MAX_ATOMIC + 1
  assert.throws(() => app.parseAtomic("1.000000001")); // 9 decimals rejected
  assert.throws(() => app.parseAtomic("1e3"));
  assert.throws(() => app.parseAtomic("-1.0"));
  assert.throws(() => app.parseAtomic(100));
});

test("checkout: 0% direct/escrow, +0.5% protection, sponsored gas, 45m undo", () => {
  const direct = app.checkoutSummary("100.00000000", "direct");
  assert.equal(direct.fee, "0.00000000");
  assert.equal(direct.total, "100.00000000");
  assert.equal(direct.gas, "0.00000000");
  assert.equal(direct.undoWindowMinutes, 45);
  const prot = app.checkoutSummary("100.00000000", "protection");
  assert.equal(prot.fee, "0.50000000");
  assert.equal(prot.total, "100.50000000");
  assert.equal(app.checkoutSummary("100.00000000", "escrow").fee, "0.00000000");
  // Odd atomic amount: fee floors exactly with integer math, never floats.
  assert.equal(app.checkoutSummary("0.00000003", "protection").fee, "0.00000000");
});

test("Trust Strip graduation", () => {
  assert.equal(app.trustTier(0), "Newcomer");
  assert.equal(app.trustTier(1), "Verified Trader");
  assert.equal(app.trustTier(10), "Established Trader");
  assert.equal(app.trustTier(50), "Trusted Merchant");
  assert.match(app.trustStripText(50), /Trusted Merchant/);
});

test("split payout conservation, 0-bps dust protection, and strict BPS validation", () => {
  const total = app.parseAtomic("10.00000001");
  const parts = app.splitPayout(total, [3333, 3333, 3334]);
  assert.equal(parts.reduce((a, b) => a + b, 0n), total);
  const pos = app.splitPayout(app.parseAtomic("2.50000000"), [9000, 1000]);
  assert.equal(app.formatAtomic(pos[0]), "2.25000000");
  assert.equal(app.formatAtomic(pos[1]), "0.25000000");

  // 0-bps leg must NEVER absorb rounding dust!
  const noDust = app.splitPayout(10n, [3333, 6667, 0]);
  assert.deepEqual(noDust, [3n, 7n, 0n]);
  const noDust2 = app.splitPayout(1n, [10000, 0]);
  assert.deepEqual(noDust2, [1n, 0n]);

  // Named legs work and reject duplicates
  const named = app.splitPayout(1000n, [{ id: "seller", bps: 9500 }, { id: "fee", bps: 500 }]);
  assert.deepEqual(named, [950n, 50n]);
  assert.throws(() => app.splitPayout(1000n, [{ id: "seller", bps: 5000 }, { id: "seller", bps: 5000 }]));

  // Reject negative, NaN, Infinity, float, overflow, empty, wrong sum, bad total
  assert.throws(() => app.splitPayout(total, []));
  assert.throws(() => app.splitPayout(total, [5000, 4000]));
  assert.throws(() => app.splitPayout(total, [-100, 10100]));
  assert.throws(() => app.splitPayout(total, [10500, -500]));
  assert.throws(() => app.splitPayout(total, [10001]));
  assert.throws(() => app.splitPayout(total, [NaN, 10000]));
  assert.throws(() => app.splitPayout(total, [Infinity, 0]));
  assert.throws(() => app.splitPayout(total, [5000.5, 4999.5]));
  assert.throws(() => app.splitPayout(0n, [10000]));
  assert.throws(() => app.splitPayout(9223372036854775808n, [10000]));
});

test("selective-disclosure receipt omits undisclosed fields and validates seller", () => {
  const r = app.buildReceipt({ seller: "alice", amount: "1.50000000", memo: "secret" },
    { seller: true, amount: true, memo: false });
  assert.equal(r.seller, "alice");
  assert.equal(r.amount, "1.50000000");
  assert.equal("memo" in r, false);
  assert.throws(() => app.buildReceipt({ seller: "", amount: "1.0", memo: "" }, { seller: true, amount: false, memo: false }));
});

test("passport round-trip and strict validation", () => {
  const p = app.createPassport("shop", "alice");
  assert.equal(p.type, "freebay-storefront-passport");
  assert.equal(p.version, 1);
  assert.equal(p.name, "shop");
  assert.equal(p.seller, "alice");
  assert.deepEqual(app.validatePassport(p), p);
  assert.throws(() => app.validatePassport(null));
  assert.throws(() => app.validatePassport({ type: "other", version: 1, name: "x" }));
  assert.throws(() => app.validatePassport({ type: "freebay-storefront-passport", version: 2, name: "x" }));
  assert.throws(() => app.validatePassport({ type: "freebay-storefront-passport", version: 1, name: "" }));
  assert.throws(() => app.validatePassport({ type: "freebay-storefront-passport", version: 1, name: "bad\nname" }));
  assert.throws(() => app.validatePassport({ type: "freebay-storefront-passport", version: 1, name: "ok", seller: 123 }));
});

test("canonical mastercoin:// commerce_link URI and SHA-256 cs checksum match commerce_link.rs", () => {
  // Cross-check pure-JS SHA-256 against Node's node:crypto
  for (const sample of ["", "abc", "Mastercoin:CommerceLinkCS:v1\0hello", "a".repeat(200)]) {
    const expected = crypto.createHash("sha256").update(sample, "utf8").digest("hex");
    assert.equal(app.bytesToHex(app.sha256Bytes(sample)), expected);
  }

  // Unsigned POS draft
  const draft = app.buildCommerceLinkUri({
    kind: "pay",
    pk: TEST_SELLER_PK,
    asset: "MSC",
    amt: 250000000n,
    net: "mainnet",
    rails: ["msc-l1", "btc-ln"],
    exp: 1800000000
  });
  assert.equal(draft.signed, false);
  assert.match(draft.label, /UNSIGNED DRAFT/);
  assert.ok(draft.uri.startsWith("mastercoin://pay?pk=" + TEST_SELLER_PK + "&asset=MSC&amt=250000000&net=mainnet&rails=msc-l1,btc-ln&exp=1800000000&cs="));
  assert.equal(draft.uri.includes("&sig="), false);
  const draftBody = draft.uri.slice(0, draft.uri.lastIndexOf("&cs="));
  const expectedCs = crypto.createHash("sha256")
    .update(Buffer.concat([Buffer.from("Mastercoin:CommerceLinkCS:v1\0", "utf8"), Buffer.from(draftBody, "utf8")]))
    .digest("hex")
    .slice(0, 8);
  assert.equal(draft.checksum, expectedCs);
  assert.equal(app.verifyCommerceLinkChecksum(draft.uri).signed, false);

  // Signed mastercoin://escrow URI
  const signedEscrow = app.buildCommerceLinkUri({
    kind: "escrow",
    pk: TEST_SELLER_PK,
    asset: "sUSDT",
    amt: 100000000n,
    net: "signet",
    rails: ["msc-shielded", "btc-ln"],
    exp: 1800003600,
    arb: TEST_ARBITER_PK,
    to: 144,
    fee: 50,
    sig: TEST_DER_SIG
  });
  assert.equal(signedEscrow.signed, true);
  assert.ok(signedEscrow.uri.startsWith("mastercoin://escrow?"));
  assert.ok(signedEscrow.uri.includes("&arb=" + TEST_ARBITER_PK + "&to=144&fee=50&sig=" + TEST_DER_SIG + "&cs="));
  const verified = app.verifyCommerceLinkChecksum(signedEscrow.uri);
  assert.equal(verified.ok, true);
  assert.equal(verified.kind, "escrow");
  assert.equal(verified.signed, true);

  // Tampering checksum or payload fails verification
  const tampered = signedEscrow.uri.replace("amt=100000000", "amt=100000001");
  assert.throws(() => app.verifyCommerceLinkChecksum(tampered));

  // Self-arbitration and cross-kind params rejected
  assert.throws(() => app.buildCommerceLinkUri({
    kind: "escrow", pk: TEST_SELLER_PK, asset: "MSC", amt: 100n, net: "mainnet",
    rails: ["msc-l1"], exp: 1800000000, arb: TEST_SELLER_PK, to: 144, fee: 50
  }));
  assert.throws(() => app.buildCommerceLinkUri({
    kind: "pay", pk: TEST_SELLER_PK, asset: "MSC", amt: 100n, net: "mainnet",
    rails: ["msc-l1"], exp: 1800000000, arb: TEST_ARBITER_PK, to: 144, fee: 50
  }));
});

function assertIsoQrInvariants(qr) {
  const n = qr.size;
  assert.equal(n, 17 + 4 * qr.version);
  assert.equal(qr.modules.length, n);
  assert.equal(qr.modules[0].length, n);
  assert.equal(qr.quietZone, 4);
  assert.ok(qr.mask >= 0 && qr.mask <= 7);

  // 1. All three 7x7 finder patterns + 1-module white separators
  for (const [fx, fy] of [[0, 0], [n - 7, 0], [0, n - 7]]) {
    for (let dy = -1; dy <= 7; dy++) {
      for (let dx = -1; dx <= 7; dx++) {
        const x = fx + dx;
        const y = fy + dy;
        if (x < 0 || y < 0 || x >= n || y >= n) { continue; }
        const dist = Math.max(Math.abs(dx - 3), Math.abs(dy - 3));
        const expectedDark = dist !== 2 && dist !== 4;
        assert.equal(qr.modules[y][x], expectedDark, `finder/separator mismatch at (${x},${y})`);
      }
    }
  }

  // 2. Timing patterns (row 6 and col 6, 8..n-9 alternating dark/light starting dark)
  for (let i = 8; i < n - 8; i++) {
    const expected = (i % 2) === 0;
    assert.equal(qr.modules[6][i], expected, `horizontal timing mismatch at (${i},6)`);
    assert.equal(qr.modules[i][6], expected, `vertical timing mismatch at (6,${i})`);
  }

  // 3. Fixed dark module at (8, n - 8)
  assert.equal(qr.modules[n - 8][8], true, "fixed dark module missing");

  // 4. Bottom-right 5x5 alignment pattern for V >= 2 at center (n - 7, n - 7)
  if (qr.version >= 2) {
    const cx = n - 7;
    const cy = n - 7;
    for (let dy = -2; dy <= 2; dy++) {
      for (let dx = -2; dx <= 2; dx++) {
        const expectedDark = Math.max(Math.abs(dx), Math.abs(dy)) !== 1;
        assert.equal(qr.modules[cy + dy][cx + dx], expectedDark, `alignment mismatch at (${cx + dx},${cy + dy})`);
      }
    }
  }

  // 5. Verify both copies of BCH(15,5) format bits for Level M (00) + mask match each other
  const data = qr.mask & 0x07;
  let rem = data << 10;
  for (let i = 4; i >= 0; i--) {
    if ((rem & (1 << (i + 10))) !== 0) { rem ^= 0x537 << i; }
  }
  const fbits = ((data << 10) | rem) ^ 0x5412;
  for (let i = 0; i < 6; i++) {
    assert.equal(qr.modules[i][8], ((fbits >>> i) & 1) !== 0);
  }
  assert.equal(qr.modules[7][8], ((fbits >>> 6) & 1) !== 0);
  assert.equal(qr.modules[8][8], ((fbits >>> 7) & 1) !== 0);
  assert.equal(qr.modules[8][7], ((fbits >>> 8) & 1) !== 0);
  for (let i = 9; i < 15; i++) {
    assert.equal(qr.modules[8][14 - i], ((fbits >>> i) & 1) !== 0);
  }
  for (let i = 0; i < 8; i++) {
    assert.equal(qr.modules[8][n - 1 - i], ((fbits >>> i) & 1) !== 0);
  }
  for (let i = 8; i < 15; i++) {
    assert.equal(qr.modules[n - 15 + i][8], ((fbits >>> i) & 1) !== 0);
  }
}

test("real ISO/IEC 18004 QR encoder validates finder, separator, timing, alignment, format, and quiet zone", () => {
  // Short payload -> Version 1 (21x21)
  const v1 = app.encodeQrByteM("HELLO");
  assert.equal(v1.version, 1);
  assert.equal(v1.size, 21);
  assertIsoQrInvariants(v1);
  assert.deepEqual(app.qrCells("HELLO"), v1.modules);

  // Full canonical signed mastercoin://pay URI -> auto-sizes cleanly to V10+
  const link = app.buildCommerceLinkUri({
    kind: "pay",
    pk: TEST_SELLER_PK,
    asset: "MSC",
    amt: 250000000n,
    net: "mainnet",
    rails: ["msc-l1", "btc-ln"],
    exp: 1800000000,
    sig: TEST_DER_SIG
  });
  const qr = app.encodeQrByteM(link.uri);
  assert.ok(qr.version >= 10 && qr.version <= 22);
  assertIsoQrInvariants(qr);

  // SVG includes 4-module white quiet zone and offsets all dark rects by >= 4*m
  const svg = app.renderQrSvgString(link.uri, 4);
  const expectedDim = (qr.size + 8) * 4;
  assert.ok(svg.includes(`viewBox="0 0 ${expectedDim} ${expectedDim}"`));
  assert.ok(svg.includes('<rect width="100%" height="100%" fill="#ffffff"/>'));
  const coords = [...svg.matchAll(/<rect x="(\d+)" y="(\d+)" width="4" height="4" fill="#000000"\/>/g)];
  assert.ok(coords.length > 100);
  for (const m of coords) {
    const x = Number(m[1]);
    const y = Number(m[2]);
    assert.ok(x >= 16 && x < expectedDim - 16, `x=${x} violated 4-module quiet zone`);
    assert.ok(y >= 16 && y < expectedDim - 16, `y=${y} violated 4-module quiet zone`);
  }

  // Oversized payload fails closed
  assert.throws(() => app.encodeQrByteM("x".repeat(800)));
});

test("XSS/CSP hygiene: no float parsing, no unsafe DOM sinks, no inline handlers/styles, no CDN, no invented URI", () => {
  assert.equal(jsSource.includes("parse" + "Float"), false);
  assert.equal(jsSource.includes("inner" + "HTML"), false);
  assert.equal(jsSource.includes("outer" + "HTML"), false);
  assert.equal(jsSource.includes("freebay:pay"), false);
  assert.equal(jsSource.includes("http://cdn"), false);
  assert.equal(htmlSource.includes("http://") && htmlSource.includes("cdn"), false);
  assert.equal(/<script[^>]+src="https?:/i.test(htmlSource), false);
  assert.equal(/<link[^>]+href="https?:/i.test(htmlSource), false);
  assert.equal(/\son\w+\s*=/i.test(htmlSource), false); // no inline handlers
  assert.equal(/\sstyle\s*=/i.test(htmlSource), false); // no inline styles
  assert.ok(jsSource.includes("BigInt"));
  assert.ok(htmlSource.includes("styles.css"));
  assert.ok(htmlSource.includes("app.js"));
});
