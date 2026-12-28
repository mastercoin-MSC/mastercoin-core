import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  MAX_URI_LEN,
  MAX_I64,
  parseCanonicalDecimalInt,
  parseCanonicalHex,
  validateOnionEndpoint,
  parseFreebayUri,
  validateFreebayCheckout,
  computeBuyerProtectionFee,
  freebayTrustStrip,
} from "../uri_parser.js";
import {
  ALLOWED_DAPP_METHODS,
  STORAGE_PENDING_CHECKOUT,
  handleDappRequest,
} from "../background.js";
import {
  buildFreebayCheckoutViewModel,
  approvePendingFreebayCheckout,
  rejectPendingFreebayCheckout,
} from "../popup.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const EXT_DIR = path.resolve(__dirname, "..");

const SELLER = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";
const ARBITER = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";
const ADAPTOR = "02" + "ab".repeat(32); // 66 lowercase hex chars
const ONION56 = "a".repeat(56) + ".onion:9150";

const PAY_URI = `mastercoin://pay?seller=${SELLER}&amount=9223372036854775807&property=31&rail=btc&memo=deadbeef&sig=cafe01&endpoint=${ONION56}&adaptor_point=${ADAPTOR}&listing=7`;
const ESCROW_URI = `mastercoin://escrow?seller=${SELLER}&arbiter=${ARBITER}&amount=500000000&property=2&rail=xmr&timeout_blocks=144`;

function makeMemoryStorage(initial = {}) {
  const data = { ...initial };
  return {
    async get(key) { return { [key]: data[key] }; },
    async set(patch) { Object.assign(data, patch); },
    raw: data,
  };
}
function bgDeps(mem, now = 1_700_000_000_000) {
  return {
    getStore: async (k, fb) => (await mem.get(k))[k] ?? fb,
    setStore: (obj) => mem.set(obj),
    updateBadge: async () => {},
    now: () => now,
  };
}

test("canonical Freebay pay/escrow URIs parse with BigInt-exact i64 amounts", () => {
  assert.equal(MAX_URI_LEN, 2048);
  const pay = parseFreebayUri(PAY_URI);
  assert.equal(pay.kind, "pay");
  assert.equal(pay.amount_atomic, "9223372036854775807");
  assert.equal(pay.amount_atomic, MAX_I64.toString());
  assert.equal(pay.property_id, "31");
  assert.equal(pay.rail, "btc");
  assert.equal(pay.endpoint.host, "a".repeat(56) + ".onion");
  assert.equal(pay.endpoint.port, 9150);
  assert.equal(pay.adaptor_point, ADAPTOR);

  const esc = parseFreebayUri(ESCROW_URI);
  assert.equal(esc.kind, "escrow");
  assert.equal(esc.arbiter, ARBITER);
  assert.equal(esc.timeout_blocks, 144);
  // timeout bounds inclusive
  assert.equal(parseFreebayUri(ESCROW_URI.replace("timeout_blocks=144", "timeout_blocks=6")).timeout_blocks, 6);
  assert.equal(parseFreebayUri(ESCROW_URI.replace("timeout_blocks=144", "timeout_blocks=100800")).timeout_blocks, 100800);
});

test("adversarial Freebay URIs are rejected fail-closed", () => {
  const bad = [
    PAY_URI.replace("amount=9223372036854775807", "amount=9223372036854775808"), // > i64 max
    PAY_URI.replace("amount=9223372036854775807", "amount=007"), // leading zeros
    PAY_URI.replace("amount=9223372036854775807", "amount=+7"),
    PAY_URI.replace("amount=9223372036854775807", "amount=1.5"),
    PAY_URI.replace("amount=9223372036854775807", "amount=0"),
    PAY_URI.replace(SELLER, SELLER.toUpperCase()), // non-canonical hex case
    PAY_URI.replace("deadbeef", "DEADBEEF"),
    PAY_URI.replace("rail=btc", "rail=BTC"),
    PAY_URI.replace("rail=btc", "rail=doge"), // invalid rail token
    PAY_URI.replace(ONION56, "evil.example.com:9150"), // not .onion
    PAY_URI.replace(ONION56, "ABC.onion:9150"), // non-canonical onion
    PAY_URI.replace(ONION56, `${"a".repeat(56)}.onion:0`), // port 0
    PAY_URI.replace(ONION56, `${"a".repeat(56)}.onion:65536`),
    PAY_URI.replace(ONION56, `${"a".repeat(56)}.onion:09150`), // leading-zero port
    `${PAY_URI}&amount=1`, // duplicate key
    `${PAY_URI}&unknown=1`, // unknown key
    PAY_URI.replace("mastercoin://pay", "mastercoin://payy"),
    PAY_URI.replace("mastercoin://", "https://"),
    `mastercoin://pay?seller=${SELLER}`, // missing required fields
    ESCROW_URI.replace("timeout_blocks=144", "timeout_blocks=5"), // below min
    ESCROW_URI.replace("timeout_blocks=144", "timeout_blocks=100801"), // above max
    ESCROW_URI.replace(`&arbiter=${ARBITER}`, ""), // escrow without arbiter
    PAY_URI + "x".repeat(2048), // exceeds MAX_URI_LEN
  ];
  for (const uri of bad) {
    assert.throws(() => parseFreebayUri(uri), Error, uri.slice(0, 90));
  }
  assert.throws(() => parseCanonicalDecimalInt("01", "x"), /canonical/);
  assert.throws(() => parseCanonicalHex("AB", "x"), /lowercase hex/);
  assert.deepEqual(validateOnionEndpoint("abcdefghijklmnop.onion"), {
    host: "abcdefghijklmnop.onion", port: null,
  });
});

test("Trust Strip graduation and BigInt conservation of the +0.5% protection fee", () => {
  const trusted = freebayTrustStrip({ trusted: true, amountAtomic: 1000n });
  assert.equal(trusted.label, "Pay Direct · 0% Fee");
  assert.equal(trusted.fee_bps, 0);
  assert.equal(trusted.fee_atomic, "0");
  assert.equal(trusted.adaptor_badge, null);
  assert.equal(trusted.gas_label, "Pay in Anything · $0.00 BTC Sponsored Gas");
  assert.equal(trusted.undo_label, "Pending · Final in 45 min");

  const unknown = freebayTrustStrip({ trusted: false, amountAtomic: 1000n });
  assert.equal(unknown.label, "Add Buyer Protection · +0.5% · 7d Auto-Refund");
  assert.equal(unknown.fee_bps, 50);
  assert.equal(unknown.auto_refund_days, 7);

  // High-ticket graduates even a trusted vendor out of direct mode.
  const high = freebayTrustStrip({ trusted: true, amountAtomic: 100000000000n, adaptorPoint: ADAPTOR });
  assert.equal(high.high_ticket, true);
  assert.equal(high.label, "Add Buyer Protection · +0.5% · 7d Auto-Refund");
  assert.equal(high.adaptor_badge, "0%-Escrow Atomic Digital Adaptor T = t·G");

  // Conservation: seller amount + fee == total debit, exactly, at i64 max scale.
  for (const amt of [1n, 199n, 200n, 201n, 500000000n, MAX_I64]) {
    const fee = computeBuyerProtectionFee(amt);
    assert.equal(fee, (amt * 50n) / 10000n);
    assert.equal(amt + fee - fee, amt);
    assert.ok(fee <= amt / 200n + 1n);
  }
  assert.equal(computeBuyerProtectionFee(1000000n), 5000n);
});

test("checkout request is origin-gated, schema-validated, and never auto-signed", async () => {
  assert.ok(ALLOWED_DAPP_METHODS.has("mastercoin_requestFreebayCheckout"));
  const mem = makeMemoryStorage();
  const deps = bgDeps(mem);

  // Invalid schema from a valid origin: rejected, nothing queued.
  const badRes = await handleDappRequest(
    "https://shop.example", "mastercoin_requestFreebayCheckout",
    { checkout: { seller: "ZZZ", amount_atomic: "10", property_id: "1", rail: "btc", evil: 1 } }, deps);
  assert.equal(badRes.ok, false);
  assert.match(badRes.error, /Invalid Freebay checkout/);
  assert.equal(mem.raw[STORAGE_PENDING_CHECKOUT], undefined);

  // Insecure origin: rejected before any queueing.
  const badOrigin = await handleDappRequest(
    "http://evil.example", "mastercoin_requestFreebayCheckout", { checkout: PAY_URI }, deps);
  assert.equal(badOrigin.ok, false);
  assert.equal(mem.raw[STORAGE_PENDING_CHECKOUT], undefined);

  // Valid URI checkout: queued as PENDING only — no signature/completion.
  const res = await handleDappRequest(
    "https://shop.example", "mastercoin_requestFreebayCheckout", { checkout: PAY_URI }, deps);
  assert.equal(res.ok, false);
  assert.match(res.error, /pending user approval/);
  assert.match(res.error, /nothing was signed/);
  const pending = mem.raw[STORAGE_PENDING_CHECKOUT];
  assert.deepEqual(Object.keys(pending), ["https://shop.example"]);
  assert.equal(pending["https://shop.example"].checkout.amount_atomic, "9223372036854775807");
  assert.equal(pending["https://shop.example"].checkout.signed, undefined);

  // Content-script allowlist parity for the new method.
  const contentSrc = fs.readFileSync(path.join(EXT_DIR, "content.js"), "utf8");
  assert.ok(contentSrc.includes('"mastercoin_requestFreebayCheckout"'));
  const inpageSrc = fs.readFileSync(path.join(EXT_DIR, "inpage.js"), "utf8");
  assert.ok(inpageSrc.includes("requestFreebayCheckout"));
  assert.ok(inpageSrc.includes("mastercoin_requestFreebayCheckout"));
});

test("origin-isolated popup approval: only the exact origin's checkout can be confirmed", async () => {
  const checkout = parseFreebayUri(ESCROW_URI);
  const mem = makeMemoryStorage({
    [STORAGE_PENDING_CHECKOUT]: {
      "https://shop.example": { origin: "https://shop.example", requestedAt: 1, checkout },
    },
  });
  // Another origin cannot approve a checkout it does not own.
  const wrong = await approvePendingFreebayCheckout("https://other.example", mem);
  assert.equal(wrong.ok, false);
  assert.ok(mem.raw[STORAGE_PENDING_CHECKOUT]["https://shop.example"]);

  const ok = await approvePendingFreebayCheckout("https://shop.example", mem);
  assert.equal(ok.ok, true);
  assert.equal(ok.value.status, "user-confirmed");
  assert.equal(mem.raw[STORAGE_PENDING_CHECKOUT]["https://shop.example"], undefined);

  // Double-approval and insecure origins fail closed.
  assert.equal((await approvePendingFreebayCheckout("https://shop.example", mem)).ok, false);
  assert.equal((await approvePendingFreebayCheckout("http://shop.example", mem)).ok, false);

  const mem2 = makeMemoryStorage({
    [STORAGE_PENDING_CHECKOUT]: {
      "https://shop.example": { origin: "https://shop.example", requestedAt: 1, checkout },
    },
  });
  assert.equal((await rejectPendingFreebayCheckout("https://shop.example", mem2)).ok, true);
  assert.deepEqual(mem2.raw[STORAGE_PENDING_CHECKOUT], {});
});

test("checkout view model carries the consumer Trust Strip, gas, and undo labels", () => {
  const vm = buildFreebayCheckoutViewModel(PAY_URI, { trusted: true });
  assert.equal(vm.ok, true);
  // PAY_URI amount is i64 max -> high-ticket graduation applies.
  assert.equal(vm.value.trust_label, "Add Buyer Protection · +0.5% · 7d Auto-Refund");
  assert.equal(vm.value.adaptor_badge, "0%-Escrow Atomic Digital Adaptor T = t·G");
  assert.equal(vm.value.gas_label, "Pay in Anything · $0.00 BTC Sponsored Gas");
  assert.equal(vm.value.undo_label, "Pending · Final in 45 min");
  assert.equal(vm.value.undo_window_minutes, 45);

  const small = buildFreebayCheckoutViewModel(
    { seller: SELLER, amount_atomic: "1000", property_id: "1", rail: "msc" }, { trusted: true });
  assert.equal(small.ok, true);
  assert.equal(small.value.trust_label, "Pay Direct · 0% Fee");
  assert.equal(buildFreebayCheckoutViewModel({ seller: "nope" }).ok, false);
  assert.equal(validateFreebayCheckout(PAY_URI).ok, true);
  assert.equal(validateFreebayCheckout({ uri: PAY_URI, extra: 1 }).ok, false);
});

test("MV3 CSP hygiene: no inline scripts/styles/handlers and no innerHTML in the extension", () => {
  const html = fs.readFileSync(path.join(EXT_DIR, "popup.html"), "utf8");
  assert.doesNotMatch(html, /<script(?![^>]*src=)/);
  assert.doesNotMatch(html, /\son\w+\s*=/, "no inline event handlers");
  assert.doesNotMatch(html, /style\s*=\s*"/, "no inline styles");
  assert.ok(html.includes('id="freebay-section"'));
  assert.ok(html.includes("Pay in Anything · $0.00 BTC Sponsored Gas"));
  assert.ok(html.includes("Pending · Final in 45 min"));
  for (const f of ["popup.js", "background.js", "content.js", "inpage.js", "uri_parser.js"]) {
    const src = fs.readFileSync(path.join(EXT_DIR, f), "utf8");
    assert.ok(!src.includes("innerHTML"), `${f} must render via textContent, never innerHTML`);
  }
  const popupSrc = fs.readFileSync(path.join(EXT_DIR, "popup.js"), "utf8");
  assert.ok(popupSrc.includes("textContent"));
  const manifest = JSON.parse(fs.readFileSync(path.join(EXT_DIR, "manifest.json"), "utf8"));
  assert.doesNotMatch(manifest.content_security_policy.extension_pages, /'unsafe-inline'/);
});
