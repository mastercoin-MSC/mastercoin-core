import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const app = require("./app.js");
const jsSource = fs.readFileSync(new URL("./app.js", import.meta.url), "utf8");
const htmlSource = fs.readFileSync(new URL("./index.html", import.meta.url), "utf8");

test("BigInt 8-decimal atomic math is exact", () => {
  assert.equal(app.parseAtomic("1.00000000"), 100000000n);
  assert.equal(app.parseAtomic("0.00000001"), 1n);
  assert.equal(app.parseAtomic("12.34000000"), 1234000000n);
  assert.equal(app.formatAtomic(1n), "0.00000001");
  assert.equal(app.formatAtomic(app.parseAtomic("0.1") + app.parseAtomic("0.2")), "0.30000000");
  assert.throws(() => app.parseAtomic("1.000000001")); // 9 decimals rejected
  assert.throws(() => app.parseAtomic("1e3"));
  assert.throws(() => app.parseAtomic("-1.0"));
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
  assert.equal(app.checkoutSummary("10.00000000", "escrow").fee, "0.00000000");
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

test("split payout conservation (last share absorbs remainder)", () => {
  const total = app.parseAtomic("10.00000001");
  const parts = app.splitPayout(total, [3333, 3333, 3334]);
  assert.equal(parts.reduce((a, b) => a + b, 0n), total);
  const pos = app.splitPayout(app.parseAtomic("2.50000000"), [9000, 1000]);
  assert.equal(app.formatAtomic(pos[0]), "2.25000000");
  assert.equal(app.formatAtomic(pos[1]), "0.25000000");
  assert.throws(() => app.splitPayout(total, [5000, 4000]));
});

test("selective-disclosure receipt omits undisclosed fields", () => {
  const r = app.buildReceipt({ seller: "alice", amount: "1.50000000", memo: "secret" },
    { seller: true, amount: true, memo: false });
  assert.equal(r.seller, "alice");
  assert.equal(r.amount, "1.50000000");
  assert.equal("memo" in r, false);
});

test("passport round-trip shape", () => {
  const p = app.createPassport("shop", "alice");
  assert.equal(p.type, "freebay-storefront-passport");
  assert.equal(p.name, "shop");
});

test("POS QR cells are deterministic 21x21", () => {
  const a = app.qrCells("freebay:pay?amount=100", 21);
  assert.equal(a.length, 21);
  assert.equal(a[0].length, 21);
  assert.deepEqual(a, app.qrCells("freebay:pay?amount=100", 21));
});

test("XSS/CSP hygiene: no float parsing, no unsafe DOM sinks, no inline handlers/styles, no CDN", () => {
  assert.equal(jsSource.includes("parse" + "Float"), false);
  assert.equal(jsSource.includes("inner" + "HTML"), false);
  assert.equal(jsSource.includes("outer" + "HTML"), false);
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
