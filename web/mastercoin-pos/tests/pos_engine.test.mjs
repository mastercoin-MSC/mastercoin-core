import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

import {
  ATOMIC_DECIMALS,
  ATOMIC_SCALE,
  CANONICAL_URI_PARAMS,
  DCAN_ANCHOR_BYTES,
  DCAN_CLASS_C_OP_RETURN_BYTES,
  DRAFT_PAY_SCHEME,
  MAX_ATOMIC_AMOUNT,
  RECORD_CONTRACT_DCAN_PROFILE,
  RETIRED_ADDRESS_PREFIXES,
  SUPPORTED_ASSET_CODES,
  TITLE_DCAN_PROFILE,
  UNDO_WINDOW_MS,
  buildPaymentUri,
  buildPosRecordTransferBundle,
  calculateInvoice,
  createCartItem,
  createOrderRecord,
  encodeQrMatrix,
  exportLedgerCsv,
  exportSelectiveReceipt,
  formatAtomicDisplay,
  formatAtomicToDecimal,
  generateQrSvg,
  getUndoWindowStatus,
  neutralizeCsvCell,
  parseDecimalToAtomic,
  parsePaymentUri,
  sha256Hex,
  splitInvoice,
  validateRecipientAddress,
  verifyPosRecordTransferBundle,
  voidOrder,
} from "../pos_engine.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const APP_DIR = dirname(__dirname);
const VALID_ADDR = "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh";

// ---- 1. Exact BigInt Decimal <-> Atomic Conversion ----

test("parseDecimalToAtomic & formatAtomicToDecimal handle exact 8-decimal values", () => {
  assert.equal(parseDecimalToAtomic("0"), 0n);
  assert.equal(parseDecimalToAtomic("0.00000001"), 1n);
  assert.equal(parseDecimalToAtomic("1"), ATOMIC_SCALE);
  assert.equal(parseDecimalToAtomic("12.34567890"), 1_234_567_890n);
  assert.equal(parseDecimalToAtomic("12.5"), 1_250_000_000n);
  assert.equal(parseDecimalToAtomic(MAX_ATOMIC_AMOUNT), MAX_ATOMIC_AMOUNT);
  assert.equal(parseDecimalToAtomic("92233720368.54775807"), MAX_ATOMIC_AMOUNT);

  assert.equal(formatAtomicToDecimal(0n), "0.00000000");
  assert.equal(formatAtomicToDecimal(1n), "0.00000001");
  assert.equal(formatAtomicToDecimal(1_250_000_000n), "12.50000000");
  assert.equal(formatAtomicToDecimal(1_250_000_000n, 8, { trimTrailingZeros: true, minDecimals: 2 }), "12.50");
  assert.equal(formatAtomicToDecimal(MAX_ATOMIC_AMOUNT), "92233720368.54775807");

  for (const asset of SUPPORTED_ASSET_CODES) {
    assert.equal(formatAtomicDisplay(450_000_000n, asset), `4.50 ${asset}`);
  }
});

test("parseDecimalToAtomic rejects floats, NaN, Infinity, negatives, overflow, and malformed input", () => {
  const badInputs = [
    0.1,
    1,
    12.34,
    NaN,
    Infinity,
    -Infinity,
    null,
    undefined,
    true,
    {},
    "",
    "   ",
    " 1.00",
    "1.00 ",
    "-1",
    "-0.00000001",
    "+1.00",
    "1e5",
    "1E-2",
    "1.2.3",
    ".5",
    "5.",
    "1.000000001", // 9 decimals > 8
    "92233720368.54775808", // MAX_ATOMIC_AMOUNT + 1
    "999999999999999999999999",
    "12\n34",
    "12\u0000",
    -1n,
    MAX_ATOMIC_AMOUNT + 1n,
  ];

  for (const bad of badInputs) {
    assert.throws(
      () => parseDecimalToAtomic(bad, ATOMIC_DECIMALS),
      `Expected parseDecimalToAtomic(${String(bad)}) to throw`
    );
  }
});

test("formatAtomicToDecimal rejects JS numbers, negatives, and overflow BigInts", () => {
  assert.throws(() => formatAtomicToDecimal(100));
  assert.throws(() => formatAtomicToDecimal(NaN));
  assert.throws(() => formatAtomicToDecimal(-1n));
  assert.throws(() => formatAtomicToDecimal(MAX_ATOMIC_AMOUNT + 1n));
});

// ---- 2. Cart & Invoice Builder ----

test("calculateInvoice computes exact BigInt subtotal, half-up tax bps, and tip bps", () => {
  const inv = calculateInvoice({
    asset: "sUSDT",
    items: [
      { sku: "ESP-01", name: "Double Espresso", unitPriceAtomic: 450_000_000n, quantity: 2 }, // 9.00
      { sku: "CRS-03", name: "Butter Croissant", unitPriceAtomic: 475_000_000n, quantity: 1 }, // 4.75
    ],
    taxBps: 825, // 8.25%
    tipBps: 1500, // 15%
  });

  // subtotal = 13.75 = 1_375_000_000n
  assert.equal(inv.subtotalAtomic, 1_375_000_000n);
  // tax = (1_375_000_000 * 825 + 5000) / 10000 = 113_437_500n (exact)
  assert.equal(inv.taxAtomic, 113_437_500n);
  // tip = (1_375_000_000 * 1500 + 5000) / 10000 = 206_250_000n
  assert.equal(inv.tipAtomic, 206_250_000n);
  assert.equal(inv.totalAtomic, 1_375_000_000n + 113_437_500n + 206_250_000n);
});

test("calculateInvoice supports fixed atomic tip and half-up rounding on odd atomic bases", () => {
  // base = 1n, taxBps = 5000 (50%) -> (1*5000 + 5000) / 10000 = 1n (half-up)
  const inv = calculateInvoice({
    asset: "BTC",
    items: [{ sku: "SAT-1", name: "1 sat test", unitPriceAtomic: 1n, quantity: 1 }],
    taxBps: 5000,
    tipFixedAtomic: 10n,
  });
  assert.equal(inv.taxAtomic, 1n);
  assert.equal(inv.tipAtomic, 10n);
  assert.equal(inv.totalAtomic, 12n);
});

test("calculateInvoice rejects invalid items, simultaneous tipBps + tipFixedAtomic, and overflow", () => {
  assert.throws(() => calculateInvoice({ items: [], asset: "sUSDT" }));
  assert.throws(() =>
    calculateInvoice({
      items: [{ sku: "A", name: "Item", unitPriceAtomic: 100n, quantity: 1 }],
      asset: "DOGE",
    })
  );
  assert.throws(() =>
    calculateInvoice({
      items: [{ sku: "A", name: "Item", unitPriceAtomic: 100n, quantity: 1 }],
      asset: "sUSDT",
      tipBps: 1000,
      tipFixedAtomic: 50n,
    })
  );
  assert.throws(() =>
    calculateInvoice({
      items: [{ sku: "A", name: "Item", unitPriceAtomic: MAX_ATOMIC_AMOUNT, quantity: 2 }],
      asset: "sUSDT",
    })
  );
  assert.throws(() =>
    createCartItem({ sku: "A", name: "Bad\nName", unitPriceAtomic: 100n, quantity: 1 })
  );
  assert.throws(() =>
    createCartItem({ sku: "A", name: "Float", unitPriceAtomic: 100, quantity: 1 })
  );
});

// ---- 3. N-Way Split-Bill Conservation ----

test("splitInvoice proves exact conservation across prime, odd, and extreme totals", () => {
  const totals = [1n, 2n, 3n, 7n, 100n, 1_000_000_000n, 999_999_997n, MAX_ATOMIC_AMOUNT];
  const waysList = [1, 2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 97, 100];

  for (const total of totals) {
    for (const ways of waysList) {
      for (const mode of ["first", "last"]) {
        const res = splitInvoice(total, ways, { remainderMode: mode });
        assert.equal(res.conserved, true);
        assert.equal(res.shares.length, ways);
        const sum = res.shares.reduce((acc, s) => acc + s, 0n);
        assert.equal(sum, total, `Conservation failed for total=${total}, ways=${ways}, mode=${mode}`);
        // Every share differs by at most 1 atomic unit.
        const minShare = res.shares.reduce((a, b) => (a < b ? a : b));
        const maxShare = res.shares.reduce((a, b) => (a > b ? a : b));
        assert.ok(maxShare - minShare <= 1n);
      }
    }
  }
});

test("splitInvoice rejects zero/negative/overflow totals and invalid ways", () => {
  assert.throws(() => splitInvoice(0n, 2));
  assert.throws(() => splitInvoice(-10n, 2));
  assert.throws(() => splitInvoice(100, 2));
  assert.throws(() => splitInvoice(MAX_ATOMIC_AMOUNT + 1n, 2));
  assert.throws(() => splitInvoice(100n, 0));
  assert.throws(() => splitInvoice(100n, -3));
  assert.throws(() => splitInvoice(100n, 101));
  assert.throws(() => splitInvoice(100n, 2.5));
  assert.throws(() => splitInvoice(100n, 2, { remainderMode: "middle" }));
});

// ---- 4. Address Validation & Canonical mastercoin-draft://pay? URI ----

test("validateRecipientAddress accepts valid addresses and rejects all retired prefixes", () => {
  assert.equal(validateRecipientAddress(VALID_ADDR), VALID_ADDR);
  assert.equal(
    validateRecipientAddress("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"),
    "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
  );
  assert.equal(
    validateRecipientAddress("smsc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"),
    "smsc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"
  );

  for (const prefix of RETIRED_ADDRESS_PREFIXES) {
    const retiredLower = `${prefix}qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh`;
    const retiredUpper = retiredLower.toUpperCase();
    assert.throws(() => validateRecipientAddress(retiredLower), `Expected ${prefix} to be rejected`);
    assert.throws(() => validateRecipientAddress(retiredUpper), `Expected ${prefix.toUpperCase()} to be rejected`);
  }

  assert.throws(() => validateRecipientAddress(""));
  assert.throws(() => validateRecipientAddress("bc1q short"));
  assert.throws(() => validateRecipientAddress("bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh\n"));
});

test("buildPaymentUri & parsePaymentUri round-trip canonically with URL encoding", () => {
  const uri = buildPaymentUri({
    address: VALID_ADDR,
    amountAtomic: 1_250_000_000n,
    asset: "sUSDT",
    invoiceId: "POS-1001",
    memo: "Table 4 & Patio (VIP!)",
    merchant: "Sapphire Roasters",
    splitLabel: "1/3",
  });

  assert.ok(uri.startsWith(DRAFT_PAY_SCHEME));
  // Verify exact canonical key order in query string.
  const keys = uri
    .slice(DRAFT_PAY_SCHEME.length)
    .split("&")
    .map((seg) => seg.split("=")[0]);
  assert.deepEqual(keys, [...CANONICAL_URI_PARAMS]);

  const parsed = parsePaymentUri(uri);
  assert.equal(parsed.address, VALID_ADDR);
  assert.equal(parsed.amountAtomic, 1_250_000_000n);
  assert.equal(parsed.amountDecimal, "12.50000000");
  assert.equal(parsed.asset, "sUSDT");
  assert.equal(parsed.invoiceId, "POS-1001");
  assert.equal(parsed.memo, "Table 4 & Patio (VIP!)");
  assert.equal(parsed.merchant, "Sapphire Roasters");
  assert.equal(parsed.splitLabel, "1/3");
  assert.equal(parsed.canonicalUri, uri);
});

test("parsePaymentUri rejects adversarial URI injections, duplicates, non-canonical order, and bad amounts", () => {
  const base = `address=${VALID_ADDR}&amount=100000000&asset=sUSDT`;
  const adversarialUris = [
    "",
    "javascript:alert(1)",
    `mastercoin://pay?${base}`, // wrong scheme (must be mastercoin-draft://pay?)
    `${DRAFT_PAY_SCHEME}${base}#fragment`,
    `${DRAFT_PAY_SCHEME}asset=sUSDT&amount=100000000&address=${VALID_ADDR}`, // wrong param order
    `${DRAFT_PAY_SCHEME}${base}&asset=sUSDT`, // duplicate param
    `${DRAFT_PAY_SCHEME}${base}&evil=1`, // unknown param
    `${DRAFT_PAY_SCHEME}address=mscp1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh&amount=100&asset=MSC`, // retired prefix
    `${DRAFT_PAY_SCHEME}address=tmscp1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh&amount=100&asset=MSC`,
    `${DRAFT_PAY_SCHEME}address=mscq1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh&amount=100&asset=MSC`,
    `${DRAFT_PAY_SCHEME}address=mscpool1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh&amount=100&asset=MSC`,
    `${DRAFT_PAY_SCHEME}address=${VALID_ADDR}&amount=0&asset=sUSDT`, // zero amount
    `${DRAFT_PAY_SCHEME}address=${VALID_ADDR}&amount=0100&asset=sUSDT`, // leading zero
    `${DRAFT_PAY_SCHEME}address=${VALID_ADDR}&amount=-100&asset=sUSDT`, // negative
    `${DRAFT_PAY_SCHEME}address=${VALID_ADDR}&amount=1.5&asset=sUSDT`, // decimal instead of atomic
    `${DRAFT_PAY_SCHEME}address=${VALID_ADDR}&amount=9223372036854775808&asset=sUSDT`, // INT64_MAX + 1 overflow
    `${DRAFT_PAY_SCHEME}${base}&memo=hello%00world`, // encoded NUL
    `${DRAFT_PAY_SCHEME}${base}&memo=hello%0aworld`, // encoded LF
    `${DRAFT_PAY_SCHEME}${base}&memo=hello%0dworld`, // encoded CR
    `${DRAFT_PAY_SCHEME}${base}&memo=hello+world`, // '+' instead of '%20'
    `${DRAFT_PAY_SCHEME}${base}&memo=%ZZ`, // bad percent-encoding
    `${DRAFT_PAY_SCHEME}${base}\n`, // raw LF
    `${DRAFT_PAY_SCHEME}${base}&split=4/3`, // invalid split
  ];

  for (const bad of adversarialUris) {
    assert.throws(() => parsePaymentUri(bad), `Expected parsePaymentUri to reject: ${bad}`);
  }
});

// ---- 5. Pure-JS ISO/IEC 18004 QR Code Generator ----

test("encodeQrMatrix & generateQrSvg produce valid deterministic ISO/IEC 18004 QR codes", () => {
  const uri = buildPaymentUri({
    address: VALID_ADDR,
    amountAtomic: 500_000_000n,
    asset: "mUSD",
    invoiceId: "POS-42",
    memo: "Coffee",
  });

  const qr1 = encodeQrMatrix(uri);
  const qr2 = encodeQrMatrix(uri);
  assert.deepEqual(qr1, qr2);
  assert.equal(qr1.size, 17 + 4 * qr1.version);
  assert.equal(qr1.modules.length, qr1.size);
  // Check top-left finder pattern center (3,3) is dark and ring (1,1) is light, (0,0) is dark.
  assert.equal(qr1.modules[0][0], true);
  assert.equal(qr1.modules[1][1], false);
  assert.equal(qr1.modules[3][3], true);
  // Check fixed dark module at (8, size - 8).
  assert.equal(qr1.modules[qr1.size - 8][8], true);

  const svg = generateQrSvg(uri, { moduleSize: 4 });
  assert.ok(svg.startsWith('<svg xmlns="http://www.w3.org/2000/svg"'));
  assert.ok(svg.endsWith("</svg>"));
  assert.ok(svg.includes('shape-rendering="crispEdges"'));

  // Error cases
  assert.throws(() => encodeQrMatrix(""));
  assert.throws(() => encodeQrMatrix(12345));
  assert.throws(() => encodeQrMatrix("A".repeat(900))); // > V22-M capacity
  assert.throws(() => generateQrSvg("ok", { darkColor: "red" }));
});

// ---- 6. 45-Minute Undo/Void Window Tracker ----

test("45-minute undo/void window allows void up to exact boundary and blocks after expiry", () => {
  const inv = calculateInvoice({
    items: [{ sku: "ESP-01", name: "Espresso", unitPriceAtomic: 450_000_000n, quantity: 1 }],
    asset: "sUSDT",
  });
  const uri = buildPaymentUri({ address: VALID_ADDR, amountAtomic: inv.totalAtomic, asset: "sUSDT" });
  const t0 = 1_700_000_000_000;
  const order = createOrderRecord({
    invoiceId: "POS-2001",
    invoice: inv,
    merchantName: "Sapphire Roasters",
    merchantAddress: VALID_ADDR,
    paymentUri: uri,
    createdAtMs: t0,
  });

  assert.equal(UNDO_WINDOW_MS, 2_700_000);
  assert.equal(getUndoWindowStatus(order, t0).canVoid, true);
  assert.equal(getUndoWindowStatus(order, t0 + UNDO_WINDOW_MS).canVoid, true);
  assert.equal(getUndoWindowStatus(order, t0 + UNDO_WINDOW_MS).remainingMs, 0);

  // 1 ms past 45-minute window -> expired
  const expired = getUndoWindowStatus(order, t0 + UNDO_WINDOW_MS + 1);
  assert.equal(expired.canVoid, false);
  assert.equal(expired.expired, true);
  assert.throws(() => voidOrder(order, { reason: "Too late", nowMs: t0 + UNDO_WINDOW_MS + 1 }));

  // Clock skew before creation -> blocked
  assert.equal(getUndoWindowStatus(order, t0 - 1).status, "clock_skew");
  assert.throws(() => voidOrder(order, { reason: "Time travel", nowMs: t0 - 1 }));

  // Valid void at 44m 59s
  const voided = voidOrder(order, { reason: "Customer changed order", nowMs: t0 + UNDO_WINDOW_MS - 1000 });
  assert.equal(voided.status, "voided");
  assert.equal(voided.voidReason, "Customer changed order");
  assert.equal(getUndoWindowStatus(voided, t0 + 1000).canVoid, false);

  // Double void rejected
  assert.throws(() => voidOrder(voided, { reason: "Again", nowMs: t0 + 2000 }));
});

// ---- 7. Selective-Disclosure Receipt JSON Exporter ----

test("exportSelectiveReceipt redacts omitted fields and preserves deterministic SHA-256 commitment", () => {
  const inv = calculateInvoice({
    items: [{ sku: "MUG-05", name: "Ceramic Mug", unitPriceAtomic: 2_400_000_000n, quantity: 1 }],
    asset: "MSC",
    taxBps: 825,
    tipBps: 1000,
  });
  const uri = buildPaymentUri({
    address: VALID_ADDR,
    amountAtomic: inv.totalAtomic,
    asset: "MSC",
    invoiceId: "POS-3001",
    memo: "Private table note",
  });
  const order = createOrderRecord({
    invoiceId: "POS-3001",
    invoice: inv,
    merchantName: "Sapphire Roasters",
    merchantAddress: VALID_ADDR,
    paymentUri: uri,
    splits: splitInvoice(inv.totalAtomic, 3),
    memo: "Private table note",
    createdAtMs: 1_700_000_000_000,
  });

  // Minimal disclosure
  const minimal = exportSelectiveReceipt(order, {
    includeMerchant: false,
    includeAddress: false,
    includeItems: false,
    includeTaxTip: false,
    includeMemo: false,
    includeSplits: false,
    includePaymentUri: false,
  });
  assert.equal(minimal.receipt.merchantName, undefined);
  assert.equal(minimal.receipt.merchantAddress, undefined);
  assert.equal(minimal.receipt.items, undefined);
  assert.equal(minimal.receipt.memo, undefined);
  assert.equal(minimal.receipt.splitSharesAtomic, undefined);
  assert.equal(minimal.receipt.paymentUri, undefined);
  assert.match(minimal.receipt.commitmentSha256, /^[0-9a-f]{64}$/);

  // Full disclosure
  const full = exportSelectiveReceipt(order, {
    includeMerchant: true,
    includeAddress: true,
    includeItems: true,
    includeTaxTip: true,
    includeMemo: true,
    includeSplits: true,
    includePaymentUri: true,
  });
  assert.equal(full.receipt.merchantName, "Sapphire Roasters");
  assert.equal(full.receipt.merchantAddress, VALID_ADDR);
  assert.equal(full.receipt.memo, "Private table note");
  assert.equal(full.receipt.splitWays, 3);
  assert.equal(full.receipt.paymentUri, uri);
  // Commitment hash is identical regardless of which fields were disclosed.
  assert.equal(full.receipt.commitmentSha256, minimal.receipt.commitmentSha256);

  // Known SHA-256 test vector for "abc"
  assert.equal(
    sha256Hex("abc"),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
  );
});

// ---- 8. CSV Ledger Exporter & Formula-Injection Neutralization ----

test("neutralizeCsvCell & exportLedgerCsv neutralize all spreadsheet formula-injection triggers", () => {
  const payloads = [
    ["=CMD|' /C calc'!A0", `"'=CMD|' /C calc'!A0"`],
    ["+1+1", `"'+"1+1"`.replace('"', "")], // verified below explicitly
    ["-2+3", `"'-2+3"`],
    ["@SUM(1+1)", `"'@SUM(1+1)"`],
    ["\t=1+1", `"'\t=1+1"`],
    ["\r=1+1", `"'\r=1+1"`],
    ["   =HYPERLINK(\"http://evil\")", `"'   =HYPERLINK(""http://evil"")"`],
  ];

  assert.equal(neutralizeCsvCell("=CMD|' /C calc'!A0"), `"'=CMD|' /C calc'!A0"`);
  assert.equal(neutralizeCsvCell("+1+1"), `"'+1+1"`);
  assert.equal(neutralizeCsvCell("-2+3"), `"'-2+3"`);
  assert.equal(neutralizeCsvCell("@SUM(1+1)"), `"'@SUM(1+1)"`);
  assert.equal(neutralizeCsvCell("\t=1+1"), `"'\t=1+1"`);
  assert.equal(neutralizeCsvCell("\r=1+1"), `"'\r=1+1"`);
  assert.equal(
    neutralizeCsvCell('   =HYPERLINK("http://evil")'),
    `"'   =HYPERLINK(""http://evil"")"`
  );
  assert.equal(neutralizeCsvCell('Safe, "Quoted"'), `\"Safe, \"\"Quoted\"\"\"`);
  assert.equal(neutralizeCsvCell("NormalText"), "NormalText");
  assert.ok(payloads.length === 7);

  const inv = calculateInvoice({
    items: [{ sku: "A", name: "Coffee", unitPriceAtomic: 500_000_000n, quantity: 1 }],
    asset: "sUSDT",
  });
  const uri = buildPaymentUri({ address: VALID_ADDR, amountAtomic: inv.totalAtomic, asset: "sUSDT" });
  const rawOrder = createOrderRecord({
    invoiceId: "POS-9001",
    invoice: inv,
    merchantName: "=EVIL_MERCHANT()",
    merchantAddress: VALID_ADDR,
    paymentUri: uri,
    memo: "@SUM(A1:A9)",
    createdAtMs: 1_700_000_000_000,
  });
  const voidedOrder = voidOrder(rawOrder, { reason: "+cmd|calc", nowMs: 1_700_000_001_000 });

  const csv = exportLedgerCsv([voidedOrder]);
  const lines = csv.trim().split("\r\n");
  assert.equal(lines.length, 2);
  assert.ok(lines[1].includes(`"'=EVIL_MERCHANT()"`));
  assert.ok(lines[1].includes(`"'@SUM(A1:A9)"`));
  assert.ok(lines[1].includes(`"'+cmd|calc"`));
});

// ---- 9. Static HTML / JS / CSS Security Hygiene Checks ----

test("Static security hygiene: strict CSP, zero inline scripts/styles, zero innerHTML sinks", () => {
  const html = readFileSync(join(APP_DIR, "index.html"), "utf8");
  const appJs = readFileSync(join(APP_DIR, "app.js"), "utf8");
  const engineJs = readFileSync(join(APP_DIR, "pos_engine.mjs"), "utf8");
  const css = readFileSync(join(APP_DIR, "styles.css"), "utf8");

  // Exact required strict CSP directives in index.html
  assert.match(
    html,
    /<meta\s+http-equiv="Content-Security-Policy"\s+content="default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'">/
  );

  // Zero inline <script> blocks (only external <script type="module" src="app.js"></script>)
  const scriptTags = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];
  assert.equal(scriptTags.length, 1);
  assert.match(scriptTags[0][1], /src="app\.js"/);
  assert.equal(scriptTags[0][2].trim(), "");

  // Zero inline <style>, zero style="", zero on*= event handlers, zero CDN URLs
  assert.doesNotMatch(html, /<style\b/i);
  assert.doesNotMatch(html, /\sstyle\s*=/i);
  assert.doesNotMatch(html, /\son[a-z]+\s*=/i);
  assert.doesNotMatch(html, /https?:\/\//i);
  assert.doesNotMatch(css, /https?:\/\//i);

  // Zero dangerous DOM / code-execution sinks in JS files
  const forbiddenSinks = [
    /\binnerHTML\b/,
    /\bouterHTML\b/,
    /\binsertAdjacentHTML\b/,
    /\bdocument\.write\b/,
    /\beval\s*\(/,
    /\bnew\s+Function\b/,
  ];
  for (const sink of forbiddenSinks) {
    assert.doesNotMatch(appJs, sink, `Forbidden sink ${sink} found in app.js`);
    assert.doesNotMatch(engineJs, sink, `Forbidden sink ${sink} found in pos_engine.mjs`);
  }
});

// ---- 10. Mastercoin Records (DCAN v1) Ownership & Warranty Transfer Bundle ----

const SELLER_PUBKEY = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"; // G
const BUYER_PUBKEY = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"; // 2G
const OFF_CURVE_PUBKEY = "02" + "00".repeat(31) + "05";

function makePaidOrder(invoiceId = "POS-7001") {
  const inv = calculateInvoice({
    items: [{ sku: "MUG-05", name: "Ceramic Pour-Over Mug", unitPriceAtomic: 2_400_000_000n, quantity: 1 }],
    asset: "MSC",
    taxBps: 825,
    tipBps: 1000,
  });
  const uri = buildPaymentUri({
    address: VALID_ADDR,
    amountAtomic: inv.totalAtomic,
    asset: "MSC",
    invoiceId,
    memo: "Secret VIP customer note 555-0199",
    merchant: "Sapphire Secret Roasters",
  });
  return createOrderRecord({
    invoiceId,
    invoice: inv,
    merchantName: "Sapphire Secret Roasters",
    merchantAddress: VALID_ADDR,
    paymentUri: uri,
    memo: "Secret VIP customer note 555-0199",
    createdAtMs: 1_700_000_000_000,
  });
}

test("buildPosRecordTransferBundle emits exact 65B DCAN v1 & 75B OP_RETURN with zero PII", () => {
  const order = makePaidOrder("POS-7001");
  const serialHash = sha256Hex("serial-mug-001");
  const txid = sha256Hex("settlement-tx-001");

  for (const profile of [RECORD_CONTRACT_DCAN_PROFILE, TITLE_DCAN_PROFILE]) {
    const bundle = buildPosRecordTransferBundle(order, {
      profile,
      warrantyDays: 730,
      epochSeq: 42n,
      itemSerialHash: serialHash,
      settlementTxid: txid,
      sellerPubkey: SELLER_PUBKEY,
      buyerPubkey: BUYER_PUBKEY,
    });

    assert.equal(bundle.dcanHex.length, DCAN_ANCHOR_BYTES * 2);
    assert.ok(bundle.dcanHex.startsWith("4443414e01"));
    assert.equal(bundle.opReturnHex.length, DCAN_CLASS_C_OP_RETURN_BYTES * 2);
    assert.ok(bundle.opReturnHex.startsWith("6a496f6d6e69000000c84443414e01"));
    assert.ok(bundle.opReturnHex.endsWith(bundle.dcanHex));

    // Zero PII must appear anywhere in exported JSON.
    assert.equal(bundle.json.includes(order.merchantName), false);
    assert.equal(bundle.json.includes(order.merchantAddress), false);
    assert.equal(bundle.json.includes(order.memo), false);
    assert.equal(bundle.json.includes(order.paymentUri), false);

    // Round-trip through JSON.parse and verify key-order independence.
    const parsed = JSON.parse(bundle.json);
    const res = verifyPosRecordTransferBundle(parsed);
    assert.equal(res.ok, true);
    assert.equal(res.dcanBytes, 65);
    assert.equal(res.opReturnBytes, 75);
    assert.equal(res.epochSeq, "42");
    assert.equal(res.profile, profile);

    const reorderedEvent = Object.fromEntries(Object.entries(parsed.event).reverse());
    assert.equal(verifyPosRecordTransferBundle({ ...parsed, event: reorderedEvent }).ok, true);
  }
});

test("buildPosRecordTransferBundle rejects voided orders and invalid options", () => {
  const order = makePaidOrder("POS-7002");
  const voided = voidOrder(order, { reason: "Returned", nowMs: order.createdAtMs + 1000 });

  assert.throws(() => buildPosRecordTransferBundle(voided), /paid orders/);
  assert.throws(() => buildPosRecordTransferBundle(order, { warrantyDays: -1 }));
  assert.throws(() => buildPosRecordTransferBundle(order, { warrantyDays: 36501 }));
  assert.throws(() => buildPosRecordTransferBundle(order, { warrantyDays: 1.5 }));
  assert.throws(() => buildPosRecordTransferBundle(order, { epochSeq: 0n }));
  assert.throws(() => buildPosRecordTransferBundle(order, { epochSeq: "01" }));
  assert.throws(() => buildPosRecordTransferBundle(order, { itemSerialHash: "bad" }));
  assert.throws(() => buildPosRecordTransferBundle(order, { settlementTxid: "A".repeat(64) }));
  assert.throws(() => buildPosRecordTransferBundle(order, { sellerPubkey: OFF_CURVE_PUBKEY }));
  assert.throws(() => buildPosRecordTransferBundle(order, { buyerPubkey: "04" + "00".repeat(32) }));
  assert.throws(() => buildPosRecordTransferBundle(order, { sellerPubkey: SELLER_PUBKEY, buyerPubkey: SELLER_PUBKEY }));
});

test("verifyPosRecordTransferBundle fails closed on tampering and injected PII keys", () => {
  const order = makePaidOrder("POS-7003");
  const parsed = JSON.parse(buildPosRecordTransferBundle(order, {
    warrantyDays: 180,
    epochSeq: "7",
    sellerPubkey: SELLER_PUBKEY,
    buyerPubkey: BUYER_PUBKEY,
  }).json);

  assert.equal(verifyPosRecordTransferBundle(parsed).ok, true);
  assert.equal(verifyPosRecordTransferBundle({ ...parsed, event: { ...parsed.event, total_atomic: "1" } }).ok, false);
  assert.equal(verifyPosRecordTransferBundle({ ...parsed, chainHash: "00".repeat(32) }).ok, false);
  assert.equal(verifyPosRecordTransferBundle({ ...parsed, merkleRootHex: "11".repeat(32) }).ok, false);
  assert.equal(verifyPosRecordTransferBundle({ ...parsed, dcanHex: parsed.dcanHex.slice(0, -1) + (parsed.dcanHex.endsWith("0") ? "1" : "0") }).ok, false);
  assert.equal(verifyPosRecordTransferBundle({ ...parsed, opReturnHex: parsed.opReturnHex.slice(0, -1) + (parsed.opReturnHex.endsWith("0") ? "1" : "0") }).ok, false);
  assert.equal(verifyPosRecordTransferBundle({ ...parsed, profile: TITLE_DCAN_PROFILE }).ok, false);
  assert.equal(verifyPosRecordTransferBundle({ ...parsed, event: { ...parsed.event, email: "a@b.com" } }).ok, false);
  assert.equal(verifyPosRecordTransferBundle({ ...parsed, event: { ...parsed.event, memo: "leaked" } }).ok, false);
});
