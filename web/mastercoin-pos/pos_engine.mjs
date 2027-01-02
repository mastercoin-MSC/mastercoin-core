// Mastercoin Merchant Point-of-Sale (POS) & Tap-to-Pay Core Engine
// Zero dependencies. Pure ES2020. Exact BigInt atomic integer math only.

export const ATOMIC_DECIMALS = 8;
export const ATOMIC_SCALE = 100_000_000n;
// Omni Layer / Mastercoin L1 maximum positive signed 64-bit integer amount.
export const MAX_ATOMIC_AMOUNT = 9_223_372_036_854_775_807n;
export const MAX_BPS = 10_000;
export const MAX_SPLIT_WAYS = 100;
export const MAX_ITEM_QUANTITY = 1_000_000;
export const MAX_URI_LENGTH = 1024;
export const UNDO_WINDOW_MS = 45 * 60 * 1000; // 45 minutes

export const DRAFT_PAY_SCHEME = "mastercoin-draft://pay?";

export const SUPPORTED_ASSETS = Object.freeze({
  sUSDT: Object.freeze({ symbol: "sUSDT", name: "Shielded Tether USD", decimals: 8, propertyId: 31 }),
  mUSD: Object.freeze({ symbol: "mUSD", name: "Mastercoin USD", decimals: 8, propertyId: 100 }),
  BTC: Object.freeze({ symbol: "BTC", name: "Bitcoin", decimals: 8, propertyId: 0 }),
  MSC: Object.freeze({ symbol: "MSC", name: "Mastercoin", decimals: 8, propertyId: 1 }),
});

export const SUPPORTED_ASSET_CODES = Object.freeze(Object.keys(SUPPORTED_ASSETS));

// Retired address prefixes that must always be rejected.
export const RETIRED_ADDRESS_PREFIXES = Object.freeze([
  "mscp1",
  "tmscp1",
  "mscq1",
  "mscpool1",
]);

// Canonical query parameter order for mastercoin-draft://pay? URIs.
export const CANONICAL_URI_PARAMS = Object.freeze([
  "address",
  "amount",
  "asset",
  "invoice",
  "memo",
  "merchant",
  "split",
]);

const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const DECIMAL_STRING_RE = /^\d+(?:\.\d+)?$/;
const ATOMIC_STRING_RE = /^(?:0|[1-9]\d*)$/;
const INVOICE_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const SPLIT_LABEL_RE = /^([1-9]\d*)\/([1-9]\d*)$/;
const ADDRESS_CHARSET_RE = /^[A-Za-z0-9]{26,120}$/;
const CSV_FORMULA_PREFIXES = new Set(["=", "+", "-", "@", "\t", "\r"]);

function assertNoControlChars(str, fieldName) {
  if (typeof str !== "string") {
    throw new TypeError(`${fieldName} must be a string`);
  }
  if (CONTROL_CHAR_RE.test(str)) {
    throw new Error(`${fieldName} contains forbidden control characters`);
  }
}

function assertAtomicBigInt(value, fieldName, { allowZero = false } = {}) {
  if (typeof value !== "bigint") {
    throw new TypeError(`${fieldName} must be a BigInt atomic integer (floating-point money is forbidden)`);
  }
  if (allowZero ? value < 0n : value <= 0n) {
    throw new RangeError(`${fieldName} must be ${allowZero ? "non-negative" : "strictly positive"}`);
  }
  if (value > MAX_ATOMIC_AMOUNT) {
    throw new RangeError(`${fieldName} exceeds MAX_ATOMIC_AMOUNT (${MAX_ATOMIC_AMOUNT.toString()})`);
  }
  return value;
}

function assertSafeIntRange(value, min, max, fieldName) {
  if (typeof value !== "number" || !Number.isInteger(value) || value < min || value > max) {
    throw new RangeError(`${fieldName} must be an integer in [${min}, ${max}]`);
  }
  return value;
}

export function assertSupportedAsset(asset) {
  if (typeof asset !== "string" || !Object.prototype.hasOwnProperty.call(SUPPORTED_ASSETS, asset)) {
    throw new Error(`Unsupported asset: ${String(asset)}`);
  }
  return SUPPORTED_ASSETS[asset];
}

// ---- Exact Decimal <-> Atomic BigInt Conversion ----

/**
 * Parses a canonical decimal string (or BigInt) into exact atomic BigInt units.
 * Rejects JS numbers (floats), NaN, Infinity, negative values, scientific notation,
 * excess decimal precision, whitespace/control chars, and values > MAX_ATOMIC_AMOUNT.
 */
export function parseDecimalToAtomic(input, decimals = ATOMIC_DECIMALS) {
  assertSafeIntRange(decimals, 0, 18, "decimals");

  if (typeof input === "bigint") {
    return assertAtomicBigInt(input, "amount", { allowZero: true });
  }
  if (typeof input !== "string") {
    throw new TypeError("Decimal amount must be a string or BigInt (JS Number floats are rejected)");
  }
  assertNoControlChars(input, "amount");
  if (input.length === 0 || input !== input.trim()) {
    throw new Error("Decimal amount must not be empty or have surrounding whitespace");
  }
  if (!DECIMAL_STRING_RE.test(input)) {
    throw new Error(`Invalid decimal amount format: ${input}`);
  }

  const parts = input.split(".");
  const wholeStr = parts[0];
  const fracStr = parts.length === 2 ? parts[1] : "";

  if (fracStr.length > decimals) {
    throw new RangeError(`Amount has ${fracStr.length} fractional digits; maximum allowed is ${decimals}`);
  }

  const scale = 10n ** BigInt(decimals);
  const wholeAtomic = BigInt(wholeStr) * scale;
  const fracPadded = fracStr.padEnd(decimals, "0");
  const fracAtomic = fracPadded.length > 0 ? BigInt(fracPadded) : 0n;
  const total = wholeAtomic + fracAtomic;

  if (total > MAX_ATOMIC_AMOUNT) {
    throw new RangeError(`Amount exceeds MAX_ATOMIC_AMOUNT (${MAX_ATOMIC_AMOUNT.toString()})`);
  }
  return total;
}

/**
 * Formats an exact atomic BigInt into a canonical decimal string.
 * By default emits all 8 fractional digits (e.g. "12.50000000").
 */
export function formatAtomicToDecimal(atomic, decimals = ATOMIC_DECIMALS, options = {}) {
  assertSafeIntRange(decimals, 0, 18, "decimals");
  assertAtomicBigInt(atomic, "atomic", { allowZero: true });

  const { trimTrailingZeros = false, minDecimals = 0 } = options;
  assertSafeIntRange(minDecimals, 0, decimals, "minDecimals");

  if (decimals === 0) {
    return atomic.toString();
  }

  const scale = 10n ** BigInt(decimals);
  const whole = atomic / scale;
  const frac = atomic % scale;
  let fracStr = frac.toString().padStart(decimals, "0");

  if (trimTrailingZeros) {
    let end = fracStr.length;
    while (end > minDecimals && fracStr[end - 1] === "0") {
      end--;
    }
    fracStr = fracStr.slice(0, end);
  }

  return fracStr.length > 0 ? `${whole.toString()}.${fracStr}` : whole.toString();
}

export function formatAtomicDisplay(atomic, asset, { minDecimals = 2 } = {}) {
  const meta = assertSupportedAsset(asset);
  const dec = formatAtomicToDecimal(atomic, meta.decimals, {
    trimTrailingZeros: true,
    minDecimals,
  });
  return `${dec} ${meta.symbol}`;
}

// ---- Cart & Invoice Builder ----

export function createCartItem({ sku, name, unitPriceAtomic, quantity = 1 }) {
  assertNoControlChars(sku, "sku");
  assertNoControlChars(name, "name");
  const cleanSku = sku.trim();
  const cleanName = name.trim();
  if (cleanSku.length === 0 || cleanSku.length > 32) {
    throw new Error("sku must be 1..32 non-empty characters");
  }
  if (cleanName.length === 0 || cleanName.length > 80) {
    throw new Error("name must be 1..80 non-empty characters");
  }
  const unitPrice = assertAtomicBigInt(unitPriceAtomic, "unitPriceAtomic", { allowZero: false });
  const qty = assertSafeIntRange(quantity, 1, MAX_ITEM_QUANTITY, "quantity");
  const lineTotalAtomic = unitPrice * BigInt(qty);
  if (lineTotalAtomic > MAX_ATOMIC_AMOUNT) {
    throw new RangeError("Line item total exceeds MAX_ATOMIC_AMOUNT");
  }
  return Object.freeze({
    sku: cleanSku,
    name: cleanName,
    unitPriceAtomic: unitPrice,
    quantity: qty,
    lineTotalAtomic,
  });
}

function mulBpsHalfUp(baseAtomic, bps) {
  assertSafeIntRange(bps, 0, MAX_BPS, "bps");
  if (bps === 0 || baseAtomic === 0n) return 0n;
  return (baseAtomic * BigInt(bps) + 5000n) / 10_000n;
}

/**
 * Calculates an exact invoice using BigInt arithmetic.
 * Tax is computed in basis points (0..10000) with half-up integer rounding.
 * Tip may be provided as tipBps (0..10000) OR tipFixedAtomic (BigInt), never both nonzero.
 */
export function calculateInvoice({
  items,
  asset = "sUSDT",
  taxBps = 0,
  tipBps = 0,
  tipFixedAtomic = 0n,
  discountAtomic = 0n,
}) {
  const assetMeta = assertSupportedAsset(asset);
  if (!Array.isArray(items) || items.length === 0) {
    throw new Error("Invoice must contain at least one cart item");
  }

  const normalizedItems = items.map((item) => createCartItem(item));
  let subtotalAtomic = 0n;
  for (const item of normalizedItems) {
    subtotalAtomic += item.lineTotalAtomic;
    if (subtotalAtomic > MAX_ATOMIC_AMOUNT) {
      throw new RangeError("Invoice subtotal exceeds MAX_ATOMIC_AMOUNT");
    }
  }

  const discount = assertAtomicBigInt(discountAtomic, "discountAtomic", { allowZero: true });
  if (discount > subtotalAtomic) {
    throw new RangeError("discountAtomic cannot exceed subtotalAtomic");
  }
  const taxableAtomic = subtotalAtomic - discount;

  const cleanTaxBps = assertSafeIntRange(taxBps, 0, MAX_BPS, "taxBps");
  const cleanTipBps = assertSafeIntRange(tipBps, 0, MAX_BPS, "tipBps");
  const cleanTipFixed = assertAtomicBigInt(tipFixedAtomic, "tipFixedAtomic", { allowZero: true });

  if (cleanTipBps > 0 && cleanTipFixed > 0n) {
    throw new Error("Specify either tipBps or tipFixedAtomic, not both");
  }

  const taxAtomic = mulBpsHalfUp(taxableAtomic, cleanTaxBps);
  const tipAtomic = cleanTipFixed > 0n ? cleanTipFixed : mulBpsHalfUp(taxableAtomic, cleanTipBps);
  const totalAtomic = taxableAtomic + taxAtomic + tipAtomic;

  if (totalAtomic <= 0n) {
    throw new RangeError("Invoice totalAtomic must be strictly positive");
  }
  if (totalAtomic > MAX_ATOMIC_AMOUNT) {
    throw new RangeError("Invoice totalAtomic exceeds MAX_ATOMIC_AMOUNT");
  }

  return Object.freeze({
    asset: assetMeta.symbol,
    decimals: assetMeta.decimals,
    items: Object.freeze(normalizedItems),
    subtotalAtomic,
    discountAtomic: discount,
    taxableAtomic,
    taxBps: cleanTaxBps,
    taxAtomic,
    tipBps: cleanTipBps,
    tipFixedAtomic: cleanTipFixed,
    tipAtomic,
    totalAtomic,
  });
}

// ---- Exact N-Way Split-Bill Calculator ----

/**
 * Splits totalAtomic across N ways with exact conservation:
 * sum(shares) === totalAtomic is proven for every N (including primes & odd numbers).
 */
export function splitInvoice(totalAtomic, ways, { remainderMode = "first" } = {}) {
  const total = assertAtomicBigInt(totalAtomic, "totalAtomic", { allowZero: false });
  const n = assertSafeIntRange(ways, 1, MAX_SPLIT_WAYS, "ways");
  if (remainderMode !== "first" && remainderMode !== "last") {
    throw new Error(`Invalid remainderMode: ${String(remainderMode)}`);
  }

  const nBig = BigInt(n);
  const baseShareAtomic = total / nBig;
  const remainderAtomic = total % nBig;
  const remCount = Number(remainderAtomic);

  const shares = new Array(n);
  for (let i = 0; i < n; i++) {
    const getsExtra = remainderMode === "first" ? i < remCount : i >= n - remCount;
    shares[i] = baseShareAtomic + (getsExtra ? 1n : 0n);
  }

  let sum = 0n;
  for (const s of shares) sum += s;
  if (sum !== total) {
    throw new Error("Split-bill conservation invariant violated");
  }

  return Object.freeze({
    totalAtomic: total,
    ways: n,
    baseShareAtomic,
    remainderAtomic,
    remainderMode,
    shares: Object.freeze(shares),
    conserved: true,
  });
}

// ---- Address Validation & Canonical mastercoin-draft://pay? URI ----

export function validateRecipientAddress(address) {
  if (typeof address !== "string") {
    throw new TypeError("Recipient address must be a string");
  }
  assertNoControlChars(address, "address");
  if (address !== address.trim() || /\s/.test(address)) {
    throw new Error("Recipient address must not contain whitespace");
  }

  const lower = address.toLowerCase();
  for (const retired of RETIRED_ADDRESS_PREFIXES) {
    if (lower.startsWith(retired)) {
      throw new Error(`Retired address prefix "${retired}" is rejected`);
    }
  }

  if (!ADDRESS_CHARSET_RE.test(address)) {
    throw new Error("Recipient address format is invalid (expected 26..120 alphanumeric characters)");
  }

  // Require a recognized Bitcoin / Mastercoin address prefix.
  const validPrefix =
    address.startsWith("1") ||
    address.startsWith("3") ||
    address.startsWith("m") ||
    address.startsWith("n") ||
    address.startsWith("2") ||
    lower.startsWith("bc1") ||
    lower.startsWith("tb1") ||
    lower.startsWith("bcrt1") ||
    lower.startsWith("smsc1") ||
    lower.startsWith("msc1");

  if (!validPrefix) {
    throw new Error("Unrecognized recipient address prefix");
  }

  return address;
}

function encodeRfc3986(value) {
  return encodeURIComponent(value).replace(/[!'()*]/g, (c) =>
    `%${c.charCodeAt(0).toString(16).toUpperCase()}`
  );
}

/**
 * Builds a canonical `mastercoin-draft://pay?` URI with strict parameter ordering,
 * RFC 3986 URL-encoded values, exact atomic amount, and retired-prefix rejection.
 */
export function buildPaymentUri({
  address,
  amountAtomic,
  asset = "sUSDT",
  invoiceId = "",
  memo = "",
  merchant = "",
  splitLabel = "",
}) {
  const validAddr = validateRecipientAddress(address);
  const validAmount = assertAtomicBigInt(amountAtomic, "amountAtomic", { allowZero: false });
  const assetMeta = assertSupportedAsset(asset);

  const pairs = [
    ["address", validAddr],
    ["amount", validAmount.toString()],
    ["asset", assetMeta.symbol],
  ];

  if (invoiceId !== undefined && invoiceId !== null && invoiceId !== "") {
    assertNoControlChars(invoiceId, "invoiceId");
    if (!INVOICE_ID_RE.test(invoiceId)) {
      throw new Error("invoiceId must match /^[A-Za-z0-9_-]{1,64}$/");
    }
    pairs.push(["invoice", invoiceId]);
  }

  if (memo !== undefined && memo !== null && memo !== "") {
    assertNoControlChars(memo, "memo");
    if (memo.length > 128) {
      throw new RangeError("memo exceeds 128 characters");
    }
    pairs.push(["memo", memo]);
  }

  if (merchant !== undefined && merchant !== null && merchant !== "") {
    assertNoControlChars(merchant, "merchant");
    if (merchant.length > 80) {
      throw new RangeError("merchant exceeds 80 characters");
    }
    pairs.push(["merchant", merchant]);
  }

  if (splitLabel !== undefined && splitLabel !== null && splitLabel !== "") {
    assertNoControlChars(splitLabel, "splitLabel");
    const m = SPLIT_LABEL_RE.exec(splitLabel);
    if (!m) {
      throw new Error("splitLabel must be in format 'k/n' (e.g. '1/3')");
    }
    const idx = Number(m[1]);
    const total = Number(m[2]);
    if (total > MAX_SPLIT_WAYS || idx < 1 || idx > total) {
      throw new RangeError("splitLabel indices out of range");
    }
    pairs.push(["split", splitLabel]);
  }

  const query = pairs.map(([k, v]) => `${k}=${encodeRfc3986(v)}`).join("&");
  const uri = `${DRAFT_PAY_SCHEME}${query}`;
  if (uri.length > MAX_URI_LENGTH) {
    throw new RangeError(`Payment URI exceeds maximum length of ${MAX_URI_LENGTH}`);
  }
  return uri;
}

/**
 * Strictly parses and validates a canonical `mastercoin-draft://pay?` URI.
 * Rejects: wrong scheme, fragments, control chars (raw or percent-encoded),
 * duplicate parameters, unknown parameters, non-canonical parameter order,
 * retired address prefixes, zero/negative/overflow/float/leading-zero amounts.
 */
export function parsePaymentUri(rawUri) {
  if (typeof rawUri !== "string" || rawUri.length === 0) {
    throw new TypeError("Payment URI must be a non-empty string");
  }
  if (rawUri.length > MAX_URI_LENGTH) {
    throw new RangeError(`Payment URI exceeds maximum length of ${MAX_URI_LENGTH}`);
  }
  if (CONTROL_CHAR_RE.test(rawUri) || /\s/.test(rawUri)) {
    throw new Error("Payment URI contains forbidden control characters or whitespace");
  }
  if (rawUri.includes("#")) {
    throw new Error("Payment URI must not contain a fragment (#)");
  }
  if (!rawUri.startsWith(DRAFT_PAY_SCHEME)) {
    throw new Error(`Payment URI must start with ${DRAFT_PAY_SCHEME}`);
  }

  const query = rawUri.slice(DRAFT_PAY_SCHEME.length);
  if (query.length === 0) {
    throw new Error("Payment URI query string is empty");
  }

  const segments = query.split("&");
  const seen = new Map();
  let lastCanonicalIdx = -1;

  for (const seg of segments) {
    if (seg.length === 0) {
      throw new Error("Payment URI contains empty query segment");
    }
    const eqIdx = seg.indexOf("=");
    if (eqIdx <= 0) {
      throw new Error(`Malformed query segment: ${seg}`);
    }
    const key = seg.slice(0, eqIdx);
    const rawVal = seg.slice(eqIdx + 1);
    if (rawVal.length === 0) {
      throw new Error(`Parameter "${key}" has empty value`);
    }
    if (rawVal.includes("+")) {
      throw new Error(`Parameter "${key}" uses '+' instead of RFC 3986 '%20' encoding`);
    }

    const canonicalIdx = CANONICAL_URI_PARAMS.indexOf(key);
    if (canonicalIdx === -1) {
      throw new Error(`Unknown query parameter: ${key}`);
    }
    if (seen.has(key)) {
      throw new Error(`Duplicate query parameter: ${key}`);
    }
    if (canonicalIdx < lastCanonicalIdx) {
      throw new Error(`Non-canonical parameter order at "${key}"`);
    }
    lastCanonicalIdx = canonicalIdx;

    let decoded;
    try {
      decoded = decodeURIComponent(rawVal);
    } catch {
      throw new Error(`Invalid percent-encoding in parameter "${key}"`);
    }
    if (CONTROL_CHAR_RE.test(decoded)) {
      throw new Error(`Decoded parameter "${key}" contains forbidden control characters`);
    }
    seen.set(key, decoded);
  }

  if (!seen.has("address") || !seen.has("amount") || !seen.has("asset")) {
    throw new Error("Payment URI requires address, amount, and asset parameters");
  }

  const address = validateRecipientAddress(seen.get("address"));
  const amountStr = seen.get("amount");
  if (!ATOMIC_STRING_RE.test(amountStr)) {
    throw new Error(`Invalid atomic amount string: ${amountStr}`);
  }
  const amountAtomic = assertAtomicBigInt(BigInt(amountStr), "amount", { allowZero: false });
  const assetMeta = assertSupportedAsset(seen.get("asset"));

  const invoiceId = seen.get("invoice") ?? "";
  const memo = seen.get("memo") ?? "";
  const merchant = seen.get("merchant") ?? "";
  const splitLabel = seen.get("split") ?? "";

  // Re-build to verify exact canonical form and field constraints.
  const canonicalUri = buildPaymentUri({
    address,
    amountAtomic,
    asset: assetMeta.symbol,
    invoiceId,
    memo,
    merchant,
    splitLabel,
  });

  return Object.freeze({
    scheme: "mastercoin-draft://pay",
    address,
    amountAtomic,
    amountDecimal: formatAtomicToDecimal(amountAtomic, assetMeta.decimals),
    asset: assetMeta.symbol,
    invoiceId,
    memo,
    merchant,
    splitLabel,
    canonicalUri,
  });
}

// ---- Pure-JS SHA-256 (for receipt commitments, zero dependencies) ----

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function utf8ToBytes(str) {
  return new TextEncoder().encode(str);
}

export function sha256Hex(input) {
  const msg = input instanceof Uint8Array ? input : utf8ToBytes(String(input));
  const bitLen = BigInt(msg.length) * 8n;
  const padLen = ((56 - ((msg.length + 1) % 64)) + 64) % 64;
  const padded = new Uint8Array(msg.length + 1 + padLen + 8);
  padded.set(msg, 0);
  padded[msg.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setBigUint64(padded.length - 8, bitLen, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  const rotr = (x, n) => (x >>> n) | (x << (32 - n));

  for (let offset = 0; offset < padded.length; offset += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;

      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }

    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }

  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((v) => v.toString(16).padStart(8, "0"))
    .join("");
}

// ---- Pure-JS ISO/IEC 18004 QR Code Encoder (Byte mode, Level M, V1..V22) ----

const QR_EC_M = [10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28];
const QR_NB_M = [1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17];

function qrRawCodewords(v) {
  let r = (16 * v + 128) * v + 64;
  if (v >= 2) {
    const na = Math.floor(v / 7) + 2;
    r -= (25 * na - 10) * na - 55;
    if (v >= 7) r -= 36;
  }
  return Math.floor(r / 8);
}

function qrAlignPositions(v) {
  if (v === 1) return [];
  const num = Math.floor(v / 7) + 2;
  const step = Math.floor((v * 4 + num * 2 + 1) / (num * 2 - 2)) * 2;
  const size = 17 + 4 * v;
  const res = new Array(num);
  res[0] = 6;
  let pos = size - 7;
  for (let i = num - 1; i >= 1; i--) {
    res[i] = pos;
    pos -= step;
  }
  return res;
}

function qrSpecM(v) {
  const ec = QR_EC_M[v - 1];
  const nb = QR_NB_M[v - 1];
  const raw = qrRawCodewords(v);
  const dataCw = raw - ec * nb;
  const shortTot = Math.floor(raw / nb);
  const nShort = nb - (raw % nb);
  const nLong = nb - nShort;
  return {
    version: v,
    size: 17 + 4 * v,
    dataCw,
    ecPerBlock: ec,
    blocks: [nShort, shortTot - ec, nLong, nLong === 0 ? 0 : shortTot + 1 - ec],
    align: qrAlignPositions(v),
  };
}

function qrCapM(spec) {
  return Math.floor((spec.dataCw * 8 - 4 - (spec.version <= 9 ? 8 : 16)) / 8);
}

function gfMul(a, b) {
  let r = 0, x = a & 255, y = b & 255;
  for (let i = 0; i < 8; i++) {
    if (y & 1) r ^= x;
    const hi = x & 128;
    x = (x << 1) & 255;
    if (hi) x ^= 0x1d;
    y >>= 1;
  }
  return r;
}

function rsGenerator(deg) {
  let poly = [1], root = 1;
  for (let d = 0; d < deg; d++) {
    const nx = new Array(poly.length + 1).fill(0);
    for (let i = 0; i < poly.length; i++) {
      nx[i] ^= poly[i];
      nx[i + 1] ^= gfMul(poly[i], root);
    }
    poly = nx;
    root = gfMul(root, 2);
  }
  return poly;
}

function rsEncode(data, ecLen) {
  const gen = rsGenerator(ecLen);
  const rem = new Array(ecLen).fill(0);
  for (const byte of data) {
    const f = byte ^ rem[0];
    rem.shift();
    rem.push(0);
    for (let i = 0; i < ecLen; i++) {
      rem[i] ^= gfMul(gen[i + 1], f);
    }
  }
  return rem;
}

function qrFormatBits(mask) {
  // Level M = 00 -> 5-bit format data = (0 << 3) | mask = mask
  const data = mask & 7;
  let rem = data << 10;
  for (let i = 4; i >= 0; i--) {
    if (rem & (1 << (i + 10))) rem ^= 0x537 << i;
  }
  return ((data << 10) | rem) ^ 0x5412;
}

function qrVersionBits(v) {
  let rem = v << 12;
  for (let i = 5; i >= 0; i--) {
    if (rem & (1 << (i + 12))) rem ^= 0x1f25 << i;
  }
  return (v << 12) | rem;
}

function qrPenalty(grid, n) {
  let pen = 0;
  for (let y = 0; y < n; y++) {
    let run = 1;
    for (let x = 1; x < n; x++) {
      if (grid[y * n + x] === grid[y * n + x - 1]) run++;
      else {
        if (run >= 5) pen += 3 + run - 5;
        run = 1;
      }
    }
    if (run >= 5) pen += 3 + run - 5;
  }
  for (let x = 0; x < n; x++) {
    let run = 1;
    for (let y = 1; y < n; y++) {
      if (grid[y * n + x] === grid[(y - 1) * n + x]) run++;
      else {
        if (run >= 5) pen += 3 + run - 5;
        run = 1;
      }
    }
    if (run >= 5) pen += 3 + run - 5;
  }
  for (let y = 0; y < n - 1; y++) {
    for (let x = 0; x < n - 1; x++) {
      const c = grid[y * n + x];
      if (c === grid[y * n + x + 1] && c === grid[(y + 1) * n + x] && c === grid[(y + 1) * n + x + 1]) {
        pen += 3;
      }
    }
  }
  let dark = 0;
  for (const c of grid) if (c) dark++;
  pen += Math.floor(Math.abs(Math.floor((dark * 100) / (n * n)) - 50) / 5) * 10;
  return pen;
}

/**
 * Encodes a UTF-8 string or Uint8Array into a valid ISO/IEC 18004 QR Code matrix
 * (Byte mode, Error Correction Level M, Versions 1..22).
 */
export function encodeQrMatrix(payload) {
  if (typeof payload !== "string" && !(payload instanceof Uint8Array)) {
    throw new TypeError("QR payload must be a string or Uint8Array");
  }
  const bytes = payload instanceof Uint8Array ? payload : utf8ToBytes(payload);
  if (bytes.length === 0) {
    throw new Error("QR payload must not be empty");
  }

  let spec = null;
  for (let v = 1; v <= 22; v++) {
    const candidate = qrSpecM(v);
    if (bytes.length <= qrCapM(candidate)) {
      spec = candidate;
      break;
    }
  }
  if (!spec) {
    throw new RangeError("QR payload exceeds Version 22 Level M capacity (776 bytes)");
  }

  const bits = [];
  const pushBits = (val, len) => {
    for (let i = len - 1; i >= 0; i--) {
      bits.push(((val >>> i) & 1) !== 0);
    }
  };
  pushBits(4, 4); // Byte mode indicator
  pushBits(bytes.length, spec.version <= 9 ? 8 : 16);
  for (const b of bytes) pushBits(b, 8);

  const maxBits = spec.dataCw * 8;
  pushBits(0, Math.min(4, maxBits - bits.length));
  while (bits.length % 8 !== 0) bits.push(false);

  const dataBytes = [];
  for (let o = 0; o < bits.length; o += 8) {
    let val = 0;
    for (let b = 0; b < 8; b++) val = (val << 1) | (bits[o + b] ? 1 : 0);
    dataBytes.push(val);
  }
  const pads = [0xec, 0x11];
  let pi = 0;
  while (dataBytes.length < spec.dataCw) dataBytes.push(pads[pi++ % 2]);

  const [g1n, g1len, g2n, g2len] = spec.blocks;
  const dataBlocks = [];
  const ecBlocks = [];
  let cur = 0;
  for (let i = 0; i < g1n; i++) {
    const blk = dataBytes.slice(cur, cur + g1len);
    cur += g1len;
    ecBlocks.push(rsEncode(blk, spec.ecPerBlock));
    dataBlocks.push(blk);
  }
  for (let i = 0; i < g2n; i++) {
    const blk = dataBytes.slice(cur, cur + g2len);
    cur += g2len;
    ecBlocks.push(rsEncode(blk, spec.ecPerBlock));
    dataBlocks.push(blk);
  }

  const codewords = [];
  const maxD = Math.max(g1len, g2len);
  for (let i = 0; i < maxD; i++) {
    for (const blk of dataBlocks) if (i < blk.length) codewords.push(blk[i]);
  }
  for (let i = 0; i < spec.ecPerBlock; i++) {
    for (const blk of ecBlocks) codewords.push(blk[i]);
  }

  const n = spec.size;
  const base = new Array(n * n).fill(false);
  const isFn = new Array(n * n).fill(false);
  const setFn = (x, y, dark) => {
    base[y * n + x] = dark;
    isFn[y * n + x] = true;
  };

  // Finder patterns + separators
  for (const [fx, fy] of [[0, 0], [n - 7, 0], [0, n - 7]]) {
    for (let dy = -1; dy <= 7; dy++) {
      for (let dx = -1; dx <= 7; dx++) {
        const x = fx + dx;
        const y = fy + dy;
        if (x < 0 || y < 0 || x >= n || y >= n) continue;
        const dist = Math.max(Math.abs(dx - 3), Math.abs(dy - 3));
        setFn(x, y, dist !== 2 && dist !== 4);
      }
    }
  }

  // Timing patterns
  for (let i = 8; i < n - 8; i++) {
    setFn(i, 6, i % 2 === 0);
    setFn(6, i, i % 2 === 0);
  }

  // Alignment patterns
  for (const ay of spec.align) {
    for (const ax of spec.align) {
      if ((ax <= 8 && ay <= 8) || (ax >= n - 9 && ay <= 8) || (ax <= 8 && ay >= n - 9)) continue;
      for (let dy = -2; dy <= 2; dy++) {
        for (let dx = -2; dx <= 2; dx++) {
          setFn(ax + dx, ay + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
        }
      }
    }
  }

  // Format info reserved areas & dark module
  for (let i = 0; i < 9; i++) {
    if (i !== 6) {
      setFn(8, i, false);
      setFn(i, 8, false);
    }
  }
  for (let i = 0; i < 8; i++) {
    setFn(n - 1 - i, 8, false);
    setFn(8, n - 1 - i, false);
  }
  setFn(8, n - 8, true);

  // Version info for V7+
  if (spec.version >= 7) {
    const vb = qrVersionBits(spec.version);
    for (let i = 0; i < 18; i++) {
      const dark = ((vb >>> i) & 1) !== 0;
      setFn(n - 11 + (i % 3), Math.floor(i / 3), dark);
      setFn(Math.floor(i / 3), n - 11 + (i % 3), dark);
    }
  }

  // Place data + EC bits in zigzag columns
  const rawBits = [];
  for (const cw of codewords) {
    for (let b = 7; b >= 0; b--) rawBits.push(((cw >>> b) & 1) !== 0);
  }
  let bitIdx = 0;
  let upward = true;
  let col = n - 1;
  while (col > 0) {
    if (col === 6) col--;
    for (let step = 0; step < n; step++) {
      const row = upward ? n - 1 - step : step;
      for (let dc = 0; dc < 2; dc++) {
        const cx = col - dc;
        if (!isFn[row * n + cx]) {
          base[row * n + cx] = bitIdx < rawBits.length ? rawBits[bitIdx] : false;
          bitIdx++;
        }
      }
    }
    upward = !upward;
    col -= 2;
  }

  // Evaluate all 8 masks and pick lowest penalty
  let bestMask = 0;
  let bestPen = Infinity;
  let bestGrid = base;
  for (let mask = 0; mask < 8; mask++) {
    const g = base.slice();
    for (let y = 0; y < n; y++) {
      for (let x = 0; x < n; x++) {
        if (!isFn[y * n + x]) {
          let inv = false;
          if (mask === 0) inv = (x + y) % 2 === 0;
          else if (mask === 1) inv = y % 2 === 0;
          else if (mask === 2) inv = x % 3 === 0;
          else if (mask === 3) inv = (x + y) % 3 === 0;
          else if (mask === 4) inv = (Math.floor(y / 2) + Math.floor(x / 3)) % 2 === 0;
          else if (mask === 5) inv = ((x * y) % 2) + ((x * y) % 3) === 0;
          else if (mask === 6) inv = (((x * y) % 2) + ((x * y) % 3)) % 2 === 0;
          else inv = (((x + y) % 2) + ((x * y) % 3)) % 2 === 0;
          if (inv) g[y * n + x] = !g[y * n + x];
        }
      }
    }

    const fb = qrFormatBits(mask);
    for (let i = 0; i < 6; i++) g[i * n + 8] = ((fb >>> i) & 1) !== 0;
    g[7 * n + 8] = ((fb >>> 6) & 1) !== 0;
    g[8 * n + 8] = ((fb >>> 7) & 1) !== 0;
    g[8 * n + 7] = ((fb >>> 8) & 1) !== 0;
    for (let i = 9; i < 15; i++) g[8 * n + (14 - i)] = ((fb >>> i) & 1) !== 0;
    for (let i = 0; i < 8; i++) g[8 * n + (n - 1 - i)] = ((fb >>> i) & 1) !== 0;
    for (let i = 8; i < 15; i++) g[(n - 15 + i) * n + 8] = ((fb >>> i) & 1) !== 0;

    const pen = qrPenalty(g, n);
    if (pen < bestPen) {
      bestPen = pen;
      bestMask = mask;
      bestGrid = g;
    }
  }

  const modules = [];
  for (let y = 0; y < n; y++) {
    modules.push(bestGrid.slice(y * n, (y + 1) * n));
  }
  return Object.freeze({
    version: spec.version,
    size: n,
    mask: bestMask,
    quietZone: 4,
    modules,
  });
}

/**
 * Generates a deterministic SVG string for tests/export.
 * Browser DOM code renders via createElementNS directly from encodeQrMatrix().
 */
export function generateQrSvg(payload, { moduleSize = 4, darkColor = "#0b1018", lightColor = "#ffffff" } = {}) {
  const qr = encodeQrMatrix(payload);
  const m = assertSafeIntRange(moduleSize, 1, 32, "moduleSize");
  const colorRe = /^#[0-9a-fA-F]{6}$/;
  if (!colorRe.test(darkColor) || !colorRe.test(lightColor)) {
    throw new Error("QR colors must be 6-digit hex codes");
  }
  const q = qr.quietZone;
  const dim = (qr.size + 2 * q) * m;
  const parts = [
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${dim} ${dim}" width="${dim}" height="${dim}" shape-rendering="crispEdges">`,
    `<rect width="100%" height="100%" fill="${lightColor}"/>`,
  ];
  for (let y = 0; y < qr.size; y++) {
    for (let x = 0; x < qr.size; x++) {
      if (qr.modules[y][x]) {
        parts.push(`<rect x="${(x + q) * m}" y="${(y + q) * m}" width="${m}" height="${m}" fill="${darkColor}"/>`);
      }
    }
  }
  parts.push("</svg>");
  return parts.join("");
}

// ---- Order Records & 45-Minute Undo/Void Window ----

export function createOrderRecord({
  invoiceId,
  invoice,
  merchantName = "",
  merchantAddress,
  paymentUri,
  splits = null,
  memo = "",
  createdAtMs = Date.now(),
}) {
  if (!invoice || typeof invoice.totalAtomic !== "bigint") {
    throw new TypeError("Valid invoice object is required");
  }
  assertNoControlChars(invoiceId, "invoiceId");
  if (!INVOICE_ID_RE.test(invoiceId)) {
    throw new Error("invoiceId must match /^[A-Za-z0-9_-]{1,64}$/");
  }
  assertNoControlChars(merchantName, "merchantName");
  assertNoControlChars(memo, "memo");
  validateRecipientAddress(merchantAddress);
  parsePaymentUri(paymentUri);

  if (typeof createdAtMs !== "number" || !Number.isFinite(createdAtMs) || createdAtMs < 0) {
    throw new RangeError("createdAtMs must be a finite non-negative timestamp");
  }

  return Object.freeze({
    invoiceId,
    invoice,
    merchantName,
    merchantAddress,
    paymentUri,
    splits: splits || splitInvoice(invoice.totalAtomic, 1),
    memo,
    status: "paid",
    createdAtMs,
    undoDeadlineMs: createdAtMs + UNDO_WINDOW_MS,
    voidedAtMs: null,
    voidReason: null,
  });
}

export function getUndoWindowStatus(order, nowMs = Date.now()) {
  if (!order || typeof order.createdAtMs !== "number" || typeof order.undoDeadlineMs !== "number") {
    throw new TypeError("Valid order record is required");
  }
  if (typeof nowMs !== "number" || !Number.isFinite(nowMs) || nowMs < 0) {
    throw new RangeError("nowMs must be a finite non-negative timestamp");
  }

  if (order.status === "voided") {
    return Object.freeze({
      canVoid: false,
      expired: false,
      remainingMs: 0,
      status: "voided",
    });
  }

  const elapsedMs = nowMs - order.createdAtMs;
  if (elapsedMs < 0) {
    return Object.freeze({
      canVoid: false,
      expired: false,
      remainingMs: 0,
      status: "clock_skew",
    });
  }

  const remainingMs = Math.max(0, order.undoDeadlineMs - nowMs);
  const canVoid = elapsedMs <= UNDO_WINDOW_MS;
  return Object.freeze({
    canVoid,
    expired: !canVoid,
    remainingMs,
    status: canVoid ? "open" : "expired",
  });
}

export function voidOrder(order, { reason = "Merchant void", nowMs = Date.now() } = {}) {
  assertNoControlChars(reason, "reason");
  const cleanReason = reason.trim();
  if (cleanReason.length === 0 || cleanReason.length > 120) {
    throw new Error("Void reason must be 1..120 non-empty characters");
  }

  const win = getUndoWindowStatus(order, nowMs);
  if (win.status === "voided") {
    throw new Error("Order is already voided");
  }
  if (win.status === "clock_skew") {
    throw new Error("Cannot void order before its creation timestamp");
  }
  if (!win.canVoid) {
    throw new Error("45-minute undo/void window has expired");
  }

  return Object.freeze({
    ...order,
    status: "voided",
    voidedAtMs: nowMs,
    voidReason: cleanReason,
  });
}

// ---- Selective-Disclosure Receipt JSON Exporter ----

function canonicalOrderPayloadForHash(order) {
  return JSON.stringify({
    invoiceId: order.invoiceId,
    createdAtMs: order.createdAtMs,
    status: order.status,
    merchantName: order.merchantName,
    merchantAddress: order.merchantAddress,
    asset: order.invoice.asset,
    subtotalAtomic: order.invoice.subtotalAtomic.toString(),
    discountAtomic: order.invoice.discountAtomic.toString(),
    taxBps: order.invoice.taxBps,
    taxAtomic: order.invoice.taxAtomic.toString(),
    tipAtomic: order.invoice.tipAtomic.toString(),
    totalAtomic: order.invoice.totalAtomic.toString(),
    memo: order.memo,
    paymentUri: order.paymentUri,
    items: order.invoice.items.map((it) => ({
      sku: it.sku,
      name: it.name,
      unitPriceAtomic: it.unitPriceAtomic.toString(),
      quantity: it.quantity,
      lineTotalAtomic: it.lineTotalAtomic.toString(),
    })),
    splits: order.splits.shares.map((s) => s.toString()),
  });
}

export function exportSelectiveReceipt(order, disclosures = {}) {
  if (!order || !order.invoice) {
    throw new TypeError("Valid order record is required");
  }

  const opts = {
    includeMerchant: disclosures.includeMerchant ?? true,
    includeAddress: disclosures.includeAddress ?? false,
    includeItems: disclosures.includeItems ?? true,
    includeTaxTip: disclosures.includeTaxTip ?? true,
    includeMemo: disclosures.includeMemo ?? false,
    includeSplits: disclosures.includeSplits ?? false,
    includePaymentUri: disclosures.includePaymentUri ?? false,
  };

  const disclosedFields = ["invoiceId", "status", "asset", "totalAtomic", "totalDecimal", "createdAtIso"];
  const receipt = {
    schema: "mastercoin-pos-receipt/v1",
    invoiceId: order.invoiceId,
    createdAtIso: new Date(order.createdAtMs).toISOString(),
    status: order.status,
    asset: order.invoice.asset,
    totalAtomic: order.invoice.totalAtomic.toString(),
    totalDecimal: formatAtomicToDecimal(order.invoice.totalAtomic, order.invoice.decimals),
    commitmentSha256: sha256Hex(canonicalOrderPayloadForHash(order)),
  };

  if (order.status === "voided") {
    receipt.voidedAtIso = new Date(order.voidedAtMs).toISOString();
    receipt.voidReason = order.voidReason;
    disclosedFields.push("voidedAtIso", "voidReason");
  }

  if (opts.includeMerchant) {
    receipt.merchantName = order.merchantName;
    disclosedFields.push("merchantName");
  }
  if (opts.includeAddress) {
    receipt.merchantAddress = order.merchantAddress;
    disclosedFields.push("merchantAddress");
  }
  if (opts.includeItems) {
    receipt.items = order.invoice.items.map((it) => ({
      sku: it.sku,
      name: it.name,
      quantity: it.quantity,
      unitPriceAtomic: it.unitPriceAtomic.toString(),
      unitPriceDecimal: formatAtomicToDecimal(it.unitPriceAtomic, order.invoice.decimals),
      lineTotalAtomic: it.lineTotalAtomic.toString(),
      lineTotalDecimal: formatAtomicToDecimal(it.lineTotalAtomic, order.invoice.decimals),
    }));
    disclosedFields.push("items");
  }
  if (opts.includeTaxTip) {
    receipt.subtotalAtomic = order.invoice.subtotalAtomic.toString();
    receipt.subtotalDecimal = formatAtomicToDecimal(order.invoice.subtotalAtomic, order.invoice.decimals);
    receipt.taxBps = order.invoice.taxBps;
    receipt.taxAtomic = order.invoice.taxAtomic.toString();
    receipt.taxDecimal = formatAtomicToDecimal(order.invoice.taxAtomic, order.invoice.decimals);
    receipt.tipAtomic = order.invoice.tipAtomic.toString();
    receipt.tipDecimal = formatAtomicToDecimal(order.invoice.tipAtomic, order.invoice.decimals);
    disclosedFields.push("subtotal", "tax", "tip");
  }
  if (opts.includeMemo) {
    receipt.memo = order.memo;
    disclosedFields.push("memo");
  }
  if (opts.includeSplits) {
    receipt.splitWays = order.splits.ways;
    receipt.splitSharesAtomic = order.splits.shares.map((s) => s.toString());
    disclosedFields.push("splits");
  }
  if (opts.includePaymentUri) {
    receipt.paymentUri = order.paymentUri;
    disclosedFields.push("paymentUri");
  }

  receipt.disclosedFields = disclosedFields;
  return Object.freeze({
    receipt,
    json: JSON.stringify(receipt, null, 2),
  });
}

// ---- CSV Ledger Exporter with Formula-Injection Neutralization ----

/**
 * Neutralizes spreadsheet formula injection (CWE-1236) by prefixing cells starting with
 * '=', '+', '-', '@', '\t', or '\r' (including after leading spaces) with a single quote "'",
 * then applying RFC 4180 CSV quoting.
 */
export function neutralizeCsvCell(value) {
  let str = value === null || value === undefined ? "" : String(value);
  // Strip NUL bytes defensively.
  str = str.replace(/\u0000/g, "");

  const trimmedLead = str.replace(/^ +/, "");
  const needsFormulaGuard =
    (str.length > 0 && CSV_FORMULA_PREFIXES.has(str[0])) ||
    (trimmedLead.length > 0 && CSV_FORMULA_PREFIXES.has(trimmedLead[0]));

  if (needsFormulaGuard) {
    str = `'${str}`;
  }

  if (needsFormulaGuard || /[",\n\r\t]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export const CSV_LEDGER_HEADERS = Object.freeze([
  "invoice_id",
  "created_at_iso",
  "status",
  "asset",
  "subtotal_atomic",
  "subtotal_decimal",
  "tax_bps",
  "tax_atomic",
  "tip_atomic",
  "total_atomic",
  "total_decimal",
  "split_ways",
  "merchant",
  "memo",
  "void_reason",
]);

export function exportLedgerCsv(orders) {
  if (!Array.isArray(orders)) {
    throw new TypeError("orders must be an array");
  }
  const rows = [CSV_LEDGER_HEADERS.join(",")];
  for (const order of orders) {
    const inv = order.invoice;
    const cells = [
      order.invoiceId,
      new Date(order.createdAtMs).toISOString(),
      order.status,
      inv.asset,
      inv.subtotalAtomic.toString(),
      formatAtomicToDecimal(inv.subtotalAtomic, inv.decimals),
      String(inv.taxBps),
      inv.taxAtomic.toString(),
      inv.tipAtomic.toString(),
      inv.totalAtomic.toString(),
      formatAtomicToDecimal(inv.totalAtomic, inv.decimals),
      String(order.splits ? order.splits.ways : 1),
      order.merchantName || "",
      order.memo || "",
      order.voidReason || "",
    ];
    rows.push(cells.map(neutralizeCsvCell).join(","));
  }
  return rows.join("\r\n") + "\r\n";
}

// ---- Mastercoin Records (DCAN v1) Ownership & Warranty Transfer Bundle ----

export const RECORD_CONTRACT_DCAN_PROFILE = "mastercoin-record-contract/v1";
export const TITLE_DCAN_PROFILE = "mastercoin-title/v1";
export const DCAN_ANCHOR_BYTES = 65;
export const DCAN_CLASS_C_OP_RETURN_BYTES = 75;
export const DCAN_MERKLE_LEAF_PREFIX = "\x00sj-chain-hash-v1\n";

const DCAN_MAGIC_BYTES = new Uint8Array([0x44, 0x43, 0x41, 0x4e]); // "DCAN"
const OMNI_MAGIC_BYTES = new Uint8Array([0x6f, 0x6d, 0x6e, 0x69]); // "omni"
const ANYDATA_TYPE_BYTES = new Uint8Array([0x00, 0x00, 0x00, 0xc8]); // v0, type 200
const MAX_WARRANTY_DAYS = 36_500;
const MAX_U64 = 0xffff_ffff_ffff_ffffn;
const LOWER_HEX64_RE = /^[0-9a-f]{64}$/;
const EPOCH_DEC_RE = /^[1-9]\d*$/;
const SECP256K1_P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const FORBIDDEN_TRANSFER_PII_KEYS = Object.freeze([
  "merchantName",
  "merchant_name",
  "merchantAddress",
  "merchant_address",
  "memo",
  "paymentUri",
  "payment_uri",
  "email",
  "phone",
  "street",
  "customer_name",
]);

function ctStrEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const ab = utf8ToBytes(a);
  const bb = utf8ToBytes(b);
  if (ab.length !== bb.length) return false;
  let diff = 0;
  for (let i = 0; i < ab.length; i++) {
    diff |= ab[i] ^ bb[i];
  }
  return diff === 0;
}

function concatBytes(...arrays) {
  let total = 0;
  for (const arr of arrays) total += arr.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const arr of arrays) {
    out.set(arr, off);
    off += arr.length;
  }
  return out;
}

function bytesToHex(bytes) {
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

function hexToBytes(hex, expectedBytes) {
  if (typeof hex !== "string" || hex.length === 0 || hex.length % 2 !== 0 || !/^[0-9a-f]+$/.test(hex)) {
    throw new Error("Expected canonical lowercase hex string");
  }
  const len = hex.length / 2;
  if (expectedBytes !== undefined && len !== expectedBytes) {
    throw new Error(`Expected ${expectedBytes} bytes, got ${len}`);
  }
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function canonicalJson(value) {
  if (value === null || typeof value === "boolean") {
    return JSON.stringify(value);
  }
  if (typeof value === "string") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new Error("Non-finite number is forbidden in canonical JSON");
    }
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((v) => {
      if (v === undefined) {
        throw new Error("undefined value is forbidden in canonical JSON array");
      }
      return canonicalJson(v);
    }).join(",") + "]";
  }
  if (typeof value === "object") {
    const keys = Object.keys(value).sort();
    const parts = [];
    for (const k of keys) {
      if (value[k] === undefined) continue;
      parts.push(`${JSON.stringify(k)}:${canonicalJson(value[k])}`);
    }
    return "{" + parts.join(",") + "}";
  }
  throw new Error(`Unsupported value type '${typeof value}' in canonical JSON`);
}

function parseEpochSeq(val) {
  let v;
  if (typeof val === "bigint") {
    v = val;
  } else if (typeof val === "string") {
    if (!EPOCH_DEC_RE.test(val)) {
      throw new Error("epochSeq must be a canonical positive decimal integer");
    }
    v = BigInt(val);
  } else if (typeof val === "number") {
    if (!Number.isSafeInteger(val) || val < 1) {
      throw new RangeError("epochSeq must be a positive safe integer");
    }
    v = BigInt(val);
  } else {
    throw new TypeError("epochSeq must be a positive BigInt, decimal string, or safe integer");
  }
  if (v < 1n || v > MAX_U64) {
    throw new RangeError("epochSeq must be in 1..=18446744073709551615");
  }
  return v;
}

function modPow(base, exp, mod) {
  let result = 1n;
  let b = base % mod;
  let e = exp;
  while (e > 0n) {
    if ((e & 1n) === 1n) {
      result = (result * b) % mod;
    }
    e >>= 1n;
    b = (b * b) % mod;
  }
  return result;
}

function isValidCompressedPubkeyHex(hex) {
  if (typeof hex !== "string" || !/^(02|03)[0-9a-f]{64}$/.test(hex)) {
    return false;
  }
  const x = BigInt("0x" + hex.slice(2));
  if (x <= 0n || x >= SECP256K1_P) return false;
  const rhs = (((x * x) % SECP256K1_P) * x + 7n) % SECP256K1_P;
  const y = modPow(rhs, (SECP256K1_P + 1n) >> 2n, SECP256K1_P);
  return (y * y) % SECP256K1_P === rhs;
}

function encodeDcanV1AndOpReturn({ epochBig, merkleRootHex, profileDigestHex }) {
  const rootBytes = hexToBytes(merkleRootHex, 32);
  if (rootBytes.every((b) => b === 0)) {
    throw new Error("DCAN merkleRoot must not be all zeros");
  }
  const digestBytes = hexToBytes(profileDigestHex, 16);
  const dcan = new Uint8Array(DCAN_ANCHOR_BYTES);
  dcan.set(DCAN_MAGIC_BYTES, 0);
  dcan[4] = 1;
  const dv = new DataView(dcan.buffer);
  dv.setBigUint64(5, epochBig, false);
  dv.setUint32(13, 1, false);
  dcan.set(rootBytes, 17);
  dcan.set(digestBytes, 49);

  const payload = concatBytes(OMNI_MAGIC_BYTES, ANYDATA_TYPE_BYTES, dcan);
  const script = new Uint8Array(DCAN_CLASS_C_OP_RETURN_BYTES);
  script[0] = 0x6a; // OP_RETURN
  script[1] = payload.length; // 0x49 (73 bytes)
  script.set(payload, 2);

  return {
    dcanHex: bytesToHex(dcan),
    opReturnHex: bytesToHex(script),
  };
}

/**
 * Builds a zero-PII Mastercoin Records (DCAN v1) ownership & warranty transfer
 * bundle anchored to a 65-byte DCAN v1 payload and 75-byte Class C OP_RETURN script.
 * Refuses voided/unpaid orders fail-closed.
 */
export function buildPosRecordTransferBundle(order, options = {}) {
  if (!order || !order.invoice || typeof order.invoice.totalAtomic !== "bigint") {
    throw new TypeError("Valid order record is required");
  }
  if (order.status !== "paid") {
    throw new Error("Record transfer bundle can only be issued for paid orders (voided/unpaid orders rejected)");
  }
  if (!options || typeof options !== "object" || Array.isArray(options)) {
    throw new TypeError("options must be a plain object");
  }

  const warrantyDays = options.warrantyDays ?? 365;
  assertSafeIntRange(warrantyDays, 0, MAX_WARRANTY_DAYS, "warrantyDays");

  const profile = options.profile ?? RECORD_CONTRACT_DCAN_PROFILE;
  assertNoControlChars(profile, "profile");
  if (profile.length === 0 || profile.length > 256 || profile !== profile.trim()) {
    throw new Error("profile must be a non-empty trimmed printable string (<= 256 chars)");
  }

  const epochBig = parseEpochSeq(options.epochSeq ?? 1n);

  const vaultId = options.vaultId ?? `pos-vault-${order.invoiceId.toLowerCase()}`;
  assertNoControlChars(vaultId, "vaultId");
  if (vaultId.length === 0 || vaultId.length > 128) {
    throw new Error("vaultId must be a non-empty printable string (<= 128 chars)");
  }

  const itemSerialHash = options.itemSerialHash ?? null;
  if (itemSerialHash !== null && (typeof itemSerialHash !== "string" || !LOWER_HEX64_RE.test(itemSerialHash))) {
    throw new Error("itemSerialHash must be 64 lowercase hex characters or null");
  }

  const settlementTxid = options.settlementTxid ?? null;
  if (settlementTxid !== null && (typeof settlementTxid !== "string" || !LOWER_HEX64_RE.test(settlementTxid))) {
    throw new Error("settlementTxid must be 64 lowercase hex characters or null");
  }

  const sellerPubkey = options.sellerPubkey ?? null;
  if (sellerPubkey !== null && !isValidCompressedPubkeyHex(sellerPubkey)) {
    throw new Error("sellerPubkey must be a valid 33-byte compressed secp256k1 pubkey hex or null");
  }

  const buyerPubkey = options.buyerPubkey ?? null;
  if (buyerPubkey !== null && !isValidCompressedPubkeyHex(buyerPubkey)) {
    throw new Error("buyerPubkey must be a valid 33-byte compressed secp256k1 pubkey hex or null");
  }

  if (sellerPubkey !== null && buyerPubkey !== null && ctStrEqual(sellerPubkey, buyerPubkey)) {
    throw new Error("buyerPubkey must differ from sellerPubkey");
  }

  const event = Object.freeze({
    schema: "mastercoin-pos-record-transfer-event-v1",
    invoice_id: order.invoiceId,
    vault_id: vaultId,
    receipt_commitment_sha256: sha256Hex(canonicalOrderPayloadForHash(order)),
    asset: order.invoice.asset,
    total_atomic: order.invoice.totalAtomic.toString(),
    item_count: order.invoice.items.length,
    warranty_days: warrantyDays,
    item_serial_hash: itemSerialHash,
    seller_pubkey: sellerPubkey,
    buyer_pubkey: buyerPubkey,
    settlement_txid: settlementTxid,
    profile,
    issued_at_unix: String(Math.floor(order.createdAtMs / 1000)),
  });

  const chainHash = sha256Hex(canonicalJson(event));
  const merkleRootHex = sha256Hex(concatBytes(utf8ToBytes(DCAN_MERKLE_LEAF_PREFIX), utf8ToBytes(chainHash)));
  const profileDigestHex = sha256Hex(utf8ToBytes(profile)).slice(0, 32);
  const { dcanHex, opReturnHex } = encodeDcanV1AndOpReturn({ epochBig, merkleRootHex, profileDigestHex });

  const bundleData = {
    schema: "mastercoin-pos-record-transfer/v1",
    invoiceId: order.invoiceId,
    vaultId,
    profile,
    epochSeq: epochBig.toString(),
    entryCount: 1,
    warrantyDays,
    event,
    chainHash,
    merkleRootHex,
    profileDigestHex,
    dcanHex,
    opReturnHex,
  };

  return Object.freeze({
    ...bundleData,
    json: JSON.stringify(bundleData, null, 2),
  });
}

/**
 * Fail-closed verifier for POS DCAN v1 ownership/warranty transfer bundles.
 * Recomputes chainHash, merkleRootHex, profileDigestHex, 65-byte DCAN anchor,
 * and 75-byte Class C OP_RETURN script, and rejects any forbidden PII keys.
 */
export function verifyPosRecordTransferBundle(bundle) {
  try {
    if (!bundle || typeof bundle !== "object" || Array.isArray(bundle)) {
      return { ok: false, error: "Bundle must be a plain object" };
    }
    if (bundle.schema !== "mastercoin-pos-record-transfer/v1") {
      return { ok: false, error: "Unsupported transfer bundle schema" };
    }
    if (bundle.entryCount !== 1) {
      return { ok: false, error: "entryCount must be 1" };
    }
    const ev = bundle.event;
    if (!ev || typeof ev !== "object" || Array.isArray(ev)) {
      return { ok: false, error: "Missing transfer event object" };
    }
    if (ev.schema !== "mastercoin-pos-record-transfer-event-v1") {
      return { ok: false, error: "Unsupported transfer event schema" };
    }

    for (const badKey of FORBIDDEN_TRANSFER_PII_KEYS) {
      if (Object.prototype.hasOwnProperty.call(ev, badKey)) {
        return { ok: false, error: `Forbidden PII key '${badKey}' present in transfer event` };
      }
    }

    if (typeof bundle.invoiceId !== "string" || !INVOICE_ID_RE.test(bundle.invoiceId) || ev.invoice_id !== bundle.invoiceId) {
      return { ok: false, error: "invoiceId mismatch or invalid format" };
    }
    if (typeof bundle.vaultId !== "string" || bundle.vaultId.length === 0 || bundle.vaultId.length > 128 || CONTROL_CHAR_RE.test(bundle.vaultId) || ev.vault_id !== bundle.vaultId) {
      return { ok: false, error: "vaultId mismatch or invalid format" };
    }
    if (typeof bundle.profile !== "string" || bundle.profile.length === 0 || bundle.profile.length > 256 || CONTROL_CHAR_RE.test(bundle.profile) || bundle.profile !== bundle.profile.trim() || ev.profile !== bundle.profile) {
      return { ok: false, error: "profile mismatch or invalid format" };
    }
    assertSafeIntRange(bundle.warrantyDays, 0, MAX_WARRANTY_DAYS, "warrantyDays");
    if (ev.warranty_days !== bundle.warrantyDays) {
      return { ok: false, error: "warrantyDays mismatch" };
    }
    const epochBig = parseEpochSeq(bundle.epochSeq);

    assertSupportedAsset(ev.asset);
    if (typeof ev.total_atomic !== "string" || !ATOMIC_STRING_RE.test(ev.total_atomic)) {
      return { ok: false, error: "Invalid event total_atomic" };
    }
    assertAtomicBigInt(BigInt(ev.total_atomic), "total_atomic", { allowZero: false });
    assertSafeIntRange(ev.item_count, 1, MAX_ITEM_QUANTITY, "item_count");
    if (typeof ev.receipt_commitment_sha256 !== "string" || !LOWER_HEX64_RE.test(ev.receipt_commitment_sha256)) {
      return { ok: false, error: "Invalid receipt_commitment_sha256" };
    }
    if (typeof ev.issued_at_unix !== "string" || !ATOMIC_STRING_RE.test(ev.issued_at_unix)) {
      return { ok: false, error: "Invalid issued_at_unix" };
    }
    if (ev.item_serial_hash !== null && (typeof ev.item_serial_hash !== "string" || !LOWER_HEX64_RE.test(ev.item_serial_hash))) {
      return { ok: false, error: "Invalid item_serial_hash" };
    }
    if (ev.settlement_txid !== null && (typeof ev.settlement_txid !== "string" || !LOWER_HEX64_RE.test(ev.settlement_txid))) {
      return { ok: false, error: "Invalid settlement_txid" };
    }
    if (ev.seller_pubkey !== null && !isValidCompressedPubkeyHex(ev.seller_pubkey)) {
      return { ok: false, error: "Invalid seller_pubkey" };
    }
    if (ev.buyer_pubkey !== null && !isValidCompressedPubkeyHex(ev.buyer_pubkey)) {
      return { ok: false, error: "Invalid buyer_pubkey" };
    }
    if (ev.seller_pubkey !== null && ev.buyer_pubkey !== null && ctStrEqual(ev.seller_pubkey, ev.buyer_pubkey)) {
      return { ok: false, error: "buyer_pubkey must differ from seller_pubkey" };
    }

    const expectedChainHash = sha256Hex(canonicalJson(ev));
    if (!ctStrEqual(bundle.chainHash, expectedChainHash)) {
      return { ok: false, error: "chainHash mismatch" };
    }
    const expectedMerkleRootHex = sha256Hex(concatBytes(utf8ToBytes(DCAN_MERKLE_LEAF_PREFIX), utf8ToBytes(expectedChainHash)));
    if (!ctStrEqual(bundle.merkleRootHex, expectedMerkleRootHex)) {
      return { ok: false, error: "merkleRootHex mismatch" };
    }
    const expectedProfileDigestHex = sha256Hex(utf8ToBytes(bundle.profile)).slice(0, 32);
    if (!ctStrEqual(bundle.profileDigestHex, expectedProfileDigestHex)) {
      return { ok: false, error: "profileDigestHex mismatch" };
    }
    const { dcanHex, opReturnHex } = encodeDcanV1AndOpReturn({
      epochBig,
      merkleRootHex: expectedMerkleRootHex,
      profileDigestHex: expectedProfileDigestHex,
    });
    if (!ctStrEqual(bundle.dcanHex, dcanHex)) {
      return { ok: false, error: "dcanHex mismatch" };
    }
    if (!ctStrEqual(bundle.opReturnHex, opReturnHex)) {
      return { ok: false, error: "opReturnHex mismatch" };
    }

    return {
      ok: true,
      dcanBytes: DCAN_ANCHOR_BYTES,
      opReturnBytes: DCAN_CLASS_C_OP_RETURN_BYTES,
      epochSeq: epochBig.toString(),
      profile: bundle.profile,
      merkleRootHex: expectedMerkleRootHex,
      profileDigestHex: expectedProfileDigestHex,
    };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}
