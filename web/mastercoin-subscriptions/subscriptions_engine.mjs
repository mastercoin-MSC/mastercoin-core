/**
 * Mastercoin Recurring Subscriptions, Membership & Creator Patronage Engine
 *
 * Pure zero-dependency ESM module using exact BigInt atomic integer arithmetic.
 * Mirrors protocol bounds and non-custodial semantics from:
 *   rust/crates/mastercoin-escrow/src/subscriptions.rs
 *
 * Key invariants:
 * - Zero merchant pull custody: every charge is evaluated locally against
 *   per-period cap, lifetime cap, billing window, expiration, and status.
 * - 0% protocol fee invariant (PROTOCOL_FEE_BPS === 0n).
 * - Exact BigInt conservation on pro-rata refunds:
 *     creatorEarnedAtomic + subscriberRefundAtomic === cycleAmountAtomic.
 * - Canonical `mastercoin-draft://pay?` URI generation and strict parsing,
 *   rejecting retired address prefixes (mscp1/tmscp1/mscq1/mscpool1/etc.),
 *   Exodus addresses, and mainnet native witness recipients.
 */

// ============================================================================
// Protocol Constants (parity with rust/crates/mastercoin-escrow/src/subscriptions.rs)
// ============================================================================

export const MAX_INT_8_BYTES = 9223372036854775807n; // i64::MAX
export const MAX_UINT_32 = 4294967295n;
export const MAX_UINT_64 = 18446744073709551615n;

export const MAX_SUBSCRIPTION_LABEL_LEN = 80;
export const MAX_PLAN_ID_LEN = 64;
export const MIN_SUBSCRIPTION_PERIOD_SECONDS = 60n; // 1 minute
export const MAX_SUBSCRIPTION_PERIOD_SECONDS = 31536000n; // 365 days
export const SECONDS_PER_BLOCK = 600n; // 10-minute nominal Bitcoin block
export const SECONDS_PER_DAY = 86400n;
export const SECONDS_PER_MONTH_30D = 2592000n; // 30 days for MRR normalization
export const MIN_INTERVAL_BLOCKS = 1n;
export const MAX_INTERVAL_BLOCKS = 52560n; // 365 * 144 blocks (31,536,000s)

export const MAX_TRACKED_SUBSCRIPTIONS = 256;
export const MAX_SETTLED_PERIODS_PER_SUBSCRIPTION = 4096;
export const MAX_GRACE_WINDOW_SECONDS = 2592000n; // 30 days max grace
export const MAX_DOORSTEP_QR_URI_LEN = 512;
export const MAX_DRAFT_URI_LEN = 2048;

export const PROTOCOL_FEE_BPS = 0n; // 0% protocol fee invariant

export const SUBSCRIPTION_MANDATE_VERSION = 1;
export const RECURRING_INVOICE_VERSION = 1;
export const SUBSCRIPTION_CANCEL_VERSION = 1;

export const SUBSCRIPTION_MANDATE_DOMAIN = "Mastercoin:SubscriptionMandate:v1\0";
export const RECURRING_INVOICE_DOMAIN = "Mastercoin:RecurringInvoice:v1\0";
export const SUBSCRIPTION_CANCEL_DOMAIN = "Mastercoin:SubscriptionCancel:v1\0";
export const DOORSTEP_QR_DOMAIN = "Mastercoin:DoorstepDeliveryQr:v1\0";

export const DRAFT_PAY_PREFIX = "mastercoin-draft://pay?";

export const SUPPORTED_NETWORKS = Object.freeze([
  "mainnet",
  "testnet",
  "regtest",
  "signet",
]);

export const CANCELLATION_POLICIES = Object.freeze([
  "pro_rata",
  "end_of_cycle",
  "immediate_no_refund",
]);

export const INTERVAL_MODES = Object.freeze(["seconds", "days", "blocks"]);

export const EXODUS_ADDRESSES = Object.freeze([
  "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P",
  "mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv",
]);

export const RETIRED_ADDRESS_PREFIXES = Object.freeze([
  "mscp1",
  "smscp1",
  "tmscp1",
  "rmscp1",
  "mscq1",
  "smscq1",
  "tmscq1",
  "rmscq1",
  "mscpool1",
  "smscpool1",
  "tmscpool1",
  "rmscpool1",
]);

const BASE58_RE = /^[1-9A-HJ-NP-Za-km-z]{25,35}$/;
const BECH32_BODY_RE = /^[02-9ac-hj-np-z]{14,90}$/;
const PLAN_ID_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const CANONICAL_UINT_RE = /^(0|[1-9][0-9]*)$/;
const CONTROL_CHAR_RE = /[\u0000-\u001F\u007F-\u009F]/;

const UTF8_ENCODER = new TextEncoder();

// ============================================================================
// Pure-JS SHA-256 (synchronous, zero dependencies, browser & Node compatible)
// ============================================================================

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

export function sha256Hex(input) {
  const bytes = typeof input === "string" ? UTF8_ENCODER.encode(input) : new Uint8Array(input);
  const bitLen = BigInt(bytes.length) * 8n;
  const padLen = ((bytes.length + 9 + 63) >> 6) << 6;
  const buf = new Uint8Array(padLen);
  buf.set(bytes);
  buf[bytes.length] = 0x80;
  const view = new DataView(buf.buffer);
  view.setUint32(padLen - 8, Number((bitLen >> 32n) & 0xffffffffn), false);
  view.setUint32(padLen - 4, Number(bitLen & 0xffffffffn), false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  for (let offset = 0; offset < padLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
      const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((n) => n.toString(16).padStart(8, "0"))
    .join("");
}

// ============================================================================
// Exact BigInt & Field Validation Helpers
// ============================================================================

export function parseStrictBigInt(value, fieldName, { min = 0n, max = MAX_UINT_64 } = {}) {
  let bi;
  if (typeof value === "bigint") {
    bi = value;
  } else if (typeof value === "number") {
    if (!Number.isInteger(value) || !Number.isSafeInteger(value)) {
      throw new RangeError(`${fieldName} must be a safe integer or BigInt`);
    }
    bi = BigInt(value);
  } else if (typeof value === "string") {
    const trimmed = value.trim();
    if (trimmed !== value || !CANONICAL_UINT_RE.test(trimmed)) {
      throw new RangeError(`${fieldName} must be a canonical non-negative integer string`);
    }
    bi = BigInt(trimmed);
  } else {
    throw new TypeError(`${fieldName} must be a BigInt, safe integer, or canonical integer string`);
  }

  if (bi < min || bi > max) {
    throw new RangeError(`${fieldName} (${bi}) must be in range ${min}..=${max}`);
  }
  return bi;
}

export function validateOmniAmount(amount, fieldName) {
  return parseStrictBigInt(amount, fieldName, { min: 1n, max: MAX_INT_8_BYTES });
}

export function formatAtomic(atomic, decimals = 8) {
  const val = parseStrictBigInt(atomic, "atomic", { min: 0n, max: MAX_UINT_64 });
  if (decimals === 0) return val.toString();
  const scale = 10n ** BigInt(decimals);
  const whole = val / scale;
  const frac = (val % scale).toString().padStart(decimals, "0");
  return `${whole.toString()}.${frac}`;
}

export function parseDecimalToAtomic(decimalStr, decimals = 8, fieldName = "amount") {
  if (typeof decimalStr !== "string") {
    throw new TypeError(`${fieldName} must be a string`);
  }
  const s = decimalStr.trim();
  if (!/^[0-9]+(\.[0-9]+)?$/.test(s)) {
    throw new RangeError(`${fieldName} must be a non-negative decimal string`);
  }
  const [wholePart, fracPart = ""] = s.split(".");
  if (fracPart.length > decimals) {
    throw new RangeError(`${fieldName} has more than ${decimals} decimal places`);
  }
  const paddedFrac = fracPart.padEnd(decimals, "0");
  const raw = BigInt(wholePart) * (10n ** BigInt(decimals)) + BigInt(paddedFrac || "0");
  return validateOmniAmount(raw, fieldName);
}

export function validatePrintableLabel(value, maxBytes = MAX_SUBSCRIPTION_LABEL_LEN, fieldName = "label") {
  if (typeof value !== "string") {
    throw new TypeError(`${fieldName} must be a string`);
  }
  const byteLen = UTF8_ENCODER.encode(value).length;
  if (byteLen === 0 || byteLen > maxBytes) {
    throw new RangeError(`${fieldName} length ${byteLen} bytes must be in 1..=${maxBytes}`);
  }
  if (value.trim().length === 0) {
    throw new RangeError(`${fieldName} must contain at least one non-whitespace character`);
  }
  if (CONTROL_CHAR_RE.test(value)) {
    throw new RangeError(`${fieldName} must not contain control characters`);
  }
  return value;
}

export function validateNetwork(network) {
  if (typeof network !== "string" || !SUPPORTED_NETWORKS.includes(network)) {
    throw new RangeError(`network must be one of: ${SUPPORTED_NETWORKS.join(", ")}`);
  }
  return network;
}

export function hasRetiredPrefix(address) {
  if (typeof address !== "string") return false;
  const lower = address.toLowerCase();
  return RETIRED_ADDRESS_PREFIXES.some((prefix) => lower.startsWith(prefix));
}

export function isExodusAddress(address) {
  return typeof address === "string" && EXODUS_ADDRESSES.includes(address);
}

export function validateAddress(address, network, fieldName = "address") {
  validateNetwork(network);
  if (typeof address !== "string" || address.length === 0 || address.length > 128) {
    throw new RangeError(`${fieldName} must be a non-empty string up to 128 chars`);
  }
  if (CONTROL_CHAR_RE.test(address) || /\s/.test(address)) {
    throw new RangeError(`${fieldName} must not contain whitespace or control characters`);
  }
  if (hasRetiredPrefix(address)) {
    throw new RangeError(`${fieldName} uses a retired/internal Mastercoin address prefix`);
  }
  if (isExodusAddress(address)) {
    throw new RangeError(
      `${fieldName} must not be the Omni ExodusAddress (omnicored skips Exodus during Class C reference selection)`
    );
  }

  const lower = address.toLowerCase();
  if (network === "mainnet") {
    if (lower.startsWith("bc1")) {
      throw new RangeError(
        `${fieldName} cannot use native SegWit/Taproot on mainnet (omnicored v0.12.0.1 ignores mainnet witness outputs for Class C; use P2PKH, P2SH, or msc1)`
      );
    }
    const isLegacyMainnet = (address.startsWith("1") || address.startsWith("3")) && BASE58_RE.test(address);
    const isUnifiedMainnet = lower.startsWith("msc1") && BECH32_BODY_RE.test(lower.slice(4));
    if (!isLegacyMainnet && !isUnifiedMainnet) {
      throw new RangeError(`${fieldName} is not a valid mainnet Omni/Mastercoin address`);
    }
    return address;
  }

  if (network === "testnet") {
    const isLegacyTest = /^[mn2]/.test(address) && BASE58_RE.test(address);
    const isWitnessTest = lower.startsWith("tb1") && BECH32_BODY_RE.test(lower.slice(3));
    const isUnifiedTest = lower.startsWith("tmsc1") && BECH32_BODY_RE.test(lower.slice(5));
    if (!isLegacyTest && !isWitnessTest && !isUnifiedTest) {
      throw new RangeError(`${fieldName} is not a valid testnet Omni/Mastercoin address`);
    }
    return address;
  }

  if (network === "signet") {
    const isLegacySignet = /^[mn2]/.test(address) && BASE58_RE.test(address);
    const isWitnessSignet = lower.startsWith("tb1") && BECH32_BODY_RE.test(lower.slice(3));
    const isUnifiedSignet = lower.startsWith("smsc1") && BECH32_BODY_RE.test(lower.slice(5));
    if (!isLegacySignet && !isWitnessSignet && !isUnifiedSignet) {
      throw new RangeError(`${fieldName} is not a valid signet Omni/Mastercoin address`);
    }
    return address;
  }

  // regtest
  const isLegacyReg = /^[mn2]/.test(address) && BASE58_RE.test(address);
  const isWitnessReg = lower.startsWith("bcrt1") && BECH32_BODY_RE.test(lower.slice(5));
  const isUnifiedReg = lower.startsWith("rmsc1") && BECH32_BODY_RE.test(lower.slice(5));
  if (!isLegacyReg && !isWitnessReg && !isUnifiedReg) {
    throw new RangeError(`${fieldName} is not a valid regtest Omni/Mastercoin address`);
  }
  return address;
}

export function validateMandateId(mandateId, fieldName = "mandateId") {
  if (typeof mandateId !== "string" || !HEX64_RE.test(mandateId)) {
    throw new RangeError(`${fieldName} must be 64 canonical lowercase hex characters`);
  }
  if (/^0{64}$/.test(mandateId)) {
    throw new RangeError(`${fieldName} must not be all zeros`);
  }
  return mandateId;
}

export function deriveMandateId(seedMaterial) {
  const digest = sha256Hex(`${SUBSCRIPTION_MANDATE_DOMAIN}id|${seedMaterial}`);
  if (/^0{64}$/.test(digest)) {
    return sha256Hex(`${SUBSCRIPTION_MANDATE_DOMAIN}id-nonzero|${seedMaterial}`);
  }
  return digest;
}

export function resolveIntervalSeconds(intervalMode, intervalValue) {
  if (typeof intervalMode !== "string" || !INTERVAL_MODES.includes(intervalMode)) {
    throw new RangeError(`intervalMode must be one of: ${INTERVAL_MODES.join(", ")}`);
  }
  const raw = parseStrictBigInt(intervalValue, "intervalValue", { min: 1n, max: MAX_SUBSCRIPTION_PERIOD_SECONDS });
  let periodSeconds;
  if (intervalMode === "seconds") {
    periodSeconds = raw;
  } else if (intervalMode === "days") {
    periodSeconds = raw * SECONDS_PER_DAY;
  } else {
    if (raw < MIN_INTERVAL_BLOCKS || raw > MAX_INTERVAL_BLOCKS) {
      throw new RangeError(
        `intervalValue in blocks (${raw}) must be in ${MIN_INTERVAL_BLOCKS}..=${MAX_INTERVAL_BLOCKS}`
      );
    }
    periodSeconds = raw * SECONDS_PER_BLOCK;
  }
  if (
    periodSeconds < MIN_SUBSCRIPTION_PERIOD_SECONDS ||
    periodSeconds > MAX_SUBSCRIPTION_PERIOD_SECONDS
  ) {
    throw new RangeError(
      `periodSeconds (${periodSeconds}) must be in ${MIN_SUBSCRIPTION_PERIOD_SECONDS}..=${MAX_SUBSCRIPTION_PERIOD_SECONDS}`
    );
  }
  return periodSeconds;
}

// ============================================================================
// 1. Subscription Plan Builder & Validator
// ============================================================================

export function createSubscriptionPlan(input) {
  if (!input || typeof input !== "object") {
    throw new TypeError("plan input must be an object");
  }

  const planId = input.planId;
  if (typeof planId !== "string" || !PLAN_ID_RE.test(planId)) {
    throw new RangeError(`planId must match ${PLAN_ID_RE} (1..=${MAX_PLAN_ID_LEN} chars)`);
  }

  const network = validateNetwork(input.network ?? "mainnet");
  const merchantLabel = validatePrintableLabel(
    input.merchantLabel ?? input.creatorLabel,
    MAX_SUBSCRIPTION_LABEL_LEN,
    "merchantLabel"
  );
  const tierName = input.tierName
    ? validatePrintableLabel(input.tierName, MAX_SUBSCRIPTION_LABEL_LEN, "tierName")
    : "Standard";
  const creatorAddress = validateAddress(input.creatorAddress, network, "creatorAddress");
  const propertyId = parseStrictBigInt(input.propertyId, "propertyId", { min: 1n, max: MAX_UINT_32 });
  const perCycleAtomic = validateOmniAmount(input.perCycleAtomic, "perCycleAtomic");

  const intervalMode = input.intervalMode ?? "seconds";
  const intervalValue = input.intervalValue ?? input.periodSeconds;
  const periodSeconds = resolveIntervalSeconds(intervalMode, intervalValue);

  const maxRenewals = parseStrictBigInt(input.maxRenewals, "maxRenewals", {
    min: 1n,
    max: BigInt(MAX_SETTLED_PERIODS_PER_SUBSCRIPTION),
  });

  const maxGrace = periodSeconds < MAX_GRACE_WINDOW_SECONDS ? periodSeconds : MAX_GRACE_WINDOW_SECONDS;
  const graceWindowSeconds = parseStrictBigInt(input.graceWindowSeconds ?? 0n, "graceWindowSeconds", {
    min: 0n,
    max: maxGrace,
  });

  const protocolFeeBps = parseStrictBigInt(input.protocolFeeBps ?? 0n, "protocolFeeBps", {
    min: 0n,
    max: 10000n,
  });
  if (protocolFeeBps !== PROTOCOL_FEE_BPS) {
    throw new RangeError("protocolFeeBps must be 0 (0% protocol fee invariant)");
  }

  const cancellationPolicy = input.cancellationPolicy ?? "pro_rata";
  if (!CANCELLATION_POLICIES.includes(cancellationPolicy)) {
    throw new RangeError(`cancellationPolicy must be one of: ${CANCELLATION_POLICIES.join(", ")}`);
  }

  const maxLifetimeAtomic = perCycleAtomic * maxRenewals;
  if (maxLifetimeAtomic > MAX_INT_8_BYTES) {
    throw new RangeError(
      `perCycleAtomic * maxRenewals (${maxLifetimeAtomic}) exceeds Omni MAX_INT_8_BYTES (${MAX_INT_8_BYTES})`
    );
  }

  const autoApproveDefault = Boolean(input.autoApproveDefault ?? true);
  const intervalBlocksApprox = periodSeconds / SECONDS_PER_BLOCK;

  return Object.freeze({
    version: SUBSCRIPTION_MANDATE_VERSION,
    planId,
    merchantLabel,
    tierName,
    creatorAddress,
    network,
    propertyId,
    perCycleAtomic,
    intervalMode,
    intervalValue: parseStrictBigInt(intervalValue, "intervalValue", {
      min: 1n,
      max: MAX_SUBSCRIPTION_PERIOD_SECONDS,
    }),
    periodSeconds,
    intervalBlocksApprox,
    maxRenewals,
    maxLifetimeAtomic,
    graceWindowSeconds,
    protocolFeeBps: PROTOCOL_FEE_BPS,
    protocolFeeAtomic: 0n,
    creatorNetPerCycleAtomic: perCycleAtomic,
    cancellationPolicy,
    autoApproveDefault,
  });
}

export function validateSubscriptionPlan(plan) {
  createSubscriptionPlan(plan);
  return true;
}

// ============================================================================
// 2. Subscriber Mandate Builder, Spend-Cap, Schedule, Pro-Rata & Revoke
// ============================================================================

export function createSubscriberMandate(input) {
  if (!input || typeof input !== "object") {
    throw new TypeError("mandate input must be an object");
  }

  const network = validateNetwork(input.network ?? "mainnet");
  const subscriberAddress = validateAddress(input.subscriberAddress, network, "subscriberAddress");
  const creatorAddress = validateAddress(input.creatorAddress, network, "creatorAddress");
  if (subscriberAddress === creatorAddress) {
    throw new RangeError("subscriberAddress and creatorAddress must be distinct");
  }

  const merchantLabel = validatePrintableLabel(
    input.merchantLabel,
    MAX_SUBSCRIPTION_LABEL_LEN,
    "merchantLabel"
  );
  const planId = input.planId ?? "custom";
  if (typeof planId !== "string" || !PLAN_ID_RE.test(planId)) {
    throw new RangeError(`planId must match ${PLAN_ID_RE}`);
  }

  const propertyId = parseStrictBigInt(input.propertyId, "propertyId", { min: 1n, max: MAX_UINT_32 });
  const maxPerPeriodAtomic = validateOmniAmount(input.maxPerPeriodAtomic, "maxPerPeriodAtomic");
  const maxLifetimeAtomic = validateOmniAmount(input.maxLifetimeAtomic, "maxLifetimeAtomic");
  if (maxLifetimeAtomic < maxPerPeriodAtomic) {
    throw new RangeError(
      `maxLifetimeAtomic (${maxLifetimeAtomic}) must be >= maxPerPeriodAtomic (${maxPerPeriodAtomic})`
    );
  }

  const periodSeconds = parseStrictBigInt(input.periodSeconds, "periodSeconds", {
    min: MIN_SUBSCRIPTION_PERIOD_SECONDS,
    max: MAX_SUBSCRIPTION_PERIOD_SECONDS,
  });

  const maxGrace = periodSeconds < MAX_GRACE_WINDOW_SECONDS ? periodSeconds : MAX_GRACE_WINDOW_SECONDS;
  const graceWindowSeconds = parseStrictBigInt(input.graceWindowSeconds ?? 0n, "graceWindowSeconds", {
    min: 0n,
    max: maxGrace,
  });

  const maxRenewals = parseStrictBigInt(
    input.maxRenewals ?? maxLifetimeAtomic / maxPerPeriodAtomic,
    "maxRenewals",
    { min: 1n, max: BigInt(MAX_SETTLED_PERIODS_PER_SUBSCRIPTION) }
  );

  const startUnix = parseStrictBigInt(input.startUnix, "startUnix", { min: 0n, max: MAX_UINT_64 });
  const defaultExpiry = startUnix + periodSeconds * maxRenewals + graceWindowSeconds;
  const expiresAtUnix = parseStrictBigInt(input.expiresAtUnix ?? defaultExpiry, "expiresAtUnix", {
    min: 1n,
    max: MAX_UINT_64,
  });
  if (expiresAtUnix <= startUnix) {
    throw new RangeError(
      `expiresAtUnix (${expiresAtUnix}) must be strictly greater than startUnix (${startUnix})`
    );
  }

  const protocolFeeBps = parseStrictBigInt(input.protocolFeeBps ?? 0n, "protocolFeeBps", {
    min: 0n,
    max: 10000n,
  });
  if (protocolFeeBps !== PROTOCOL_FEE_BPS) {
    throw new RangeError("protocolFeeBps must be 0 (0% protocol fee invariant)");
  }

  const cancellationPolicy = input.cancellationPolicy ?? "pro_rata";
  if (!CANCELLATION_POLICIES.includes(cancellationPolicy)) {
    throw new RangeError(`cancellationPolicy must be one of: ${CANCELLATION_POLICIES.join(", ")}`);
  }

  const autoApproveUnderCap = Boolean(input.autoApproveUnderCap ?? true);

  const mandateId = input.mandateId
    ? validateMandateId(input.mandateId, "mandateId")
    : deriveMandateId(
        [
          planId,
          network,
          propertyId.toString(),
          subscriberAddress,
          creatorAddress,
          maxPerPeriodAtomic.toString(),
          maxLifetimeAtomic.toString(),
          periodSeconds.toString(),
          startUnix.toString(),
          expiresAtUnix.toString(),
          merchantLabel,
          autoApproveUnderCap ? "1" : "0",
        ].join("|")
      );

  const mandateDigestHex = computeMandateSigningDigest({
    version: SUBSCRIPTION_MANDATE_VERSION,
    mandateId,
    subscriberAddress,
    creatorAddress,
    network,
    propertyId,
    maxPerPeriodAtomic,
    maxLifetimeAtomic,
    periodSeconds,
    startUnix,
    expiresAtUnix,
    merchantLabel,
    autoApproveUnderCap,
  });

  return {
    version: SUBSCRIPTION_MANDATE_VERSION,
    mandateId,
    planId,
    subscriberAddress,
    creatorAddress,
    network,
    propertyId,
    maxPerPeriodAtomic,
    maxLifetimeAtomic,
    periodSeconds,
    graceWindowSeconds,
    maxRenewals,
    startUnix,
    expiresAtUnix,
    merchantLabel,
    autoApproveUnderCap,
    cancellationPolicy,
    protocolFeeBps: PROTOCOL_FEE_BPS,
    mandateDigestHex,
    status: "active",
    pausedAtUnix: null,
    cancelledAtUnix: null,
    cancellationReceipt: null,
    cumulativePaidAtomic: 0n,
    settledPeriods: [],
    settlementLog: [],
  };
}

export function computeMandateSigningDigest(m) {
  const canonical = [
    SUBSCRIPTION_MANDATE_DOMAIN,
    `v=${m.version}`,
    `id=${m.mandateId}`,
    `sub=${m.subscriberAddress}`,
    `mer=${m.creatorAddress}`,
    `net=${m.network}`,
    `prop=${m.propertyId.toString()}`,
    `per=${m.maxPerPeriodAtomic.toString()}`,
    `life=${m.maxLifetimeAtomic.toString()}`,
    `sec=${m.periodSeconds.toString()}`,
    `start=${m.startUnix.toString()}`,
    `exp=${m.expiresAtUnix.toString()}`,
    `lbl=${m.merchantLabel}`,
    `auto=${m.autoApproveUnderCap ? "1" : "0"}`,
  ].join("\n");
  return sha256Hex(canonical);
}

export function periodWindowStart(mandate, periodIndex) {
  const idx = parseStrictBigInt(periodIndex, "periodIndex", {
    min: 0n,
    max: BigInt(MAX_SETTLED_PERIODS_PER_SUBSCRIPTION - 1),
  });
  const offset = idx * mandate.periodSeconds;
  const start = mandate.startUnix + offset;
  if (start > MAX_UINT_64) {
    throw new RangeError("startUnix + periodIndex * periodSeconds overflowed u64");
  }
  return start;
}

export function computeSpendCapSummary(mandate) {
  const remainingLifetimeAtomic = mandate.maxLifetimeAtomic - mandate.cumulativePaidAtomic;
  const settledCount = BigInt(mandate.settledPeriods.length);
  const remainingByCap = remainingLifetimeAtomic / mandate.maxPerPeriodAtomic;
  const remainingBySlots =
    mandate.maxRenewals > settledCount ? mandate.maxRenewals - settledCount : 0n;
  const remainingMaxCycles = remainingByCap < remainingBySlots ? remainingByCap : remainingBySlots;
  const utilizationBps = (mandate.cumulativePaidAtomic * 10000n) / mandate.maxLifetimeAtomic;

  return {
    maxPerPeriodAtomic: mandate.maxPerPeriodAtomic,
    maxLifetimeAtomic: mandate.maxLifetimeAtomic,
    cumulativePaidAtomic: mandate.cumulativePaidAtomic,
    remainingLifetimeAtomic,
    settledCount,
    maxRenewals: mandate.maxRenewals,
    remainingMaxCycles,
    utilizationBps,
    protocolFeeAtomic: 0n,
  };
}

export function generateRenewalSchedule(mandate, { nowUnix = mandate.startUnix, maxItems = 24 } = {}) {
  const now = parseStrictBigInt(nowUnix, "nowUnix", { min: 0n, max: MAX_UINT_64 });
  const limit = Math.min(
    Number(mandate.maxRenewals),
    MAX_SETTLED_PERIODS_PER_SUBSCRIPTION,
    Math.max(1, Number(maxItems))
  );
  const settledSet = new Set(mandate.settledPeriods.map((p) => p.toString()));
  const schedule = [];
  let projectedCumulative = 0n;

  for (let i = 0; i < limit; i++) {
    const idx = BigInt(i);
    const windowStart = periodWindowStart(mandate, idx);
    if (windowStart >= mandate.expiresAtUnix) {
      break;
    }
    const windowEnd = windowStart + mandate.periodSeconds;
    const graceDeadline = windowStart + mandate.graceWindowSeconds;
    const nextProjected = projectedCumulative + mandate.maxPerPeriodAtomic;
    if (nextProjected > mandate.maxLifetimeAtomic) {
      break;
    }
    projectedCumulative = nextProjected;

    let state;
    if (settledSet.has(idx.toString())) {
      state = "settled";
    } else if (mandate.status === "cancelled") {
      state = "revoked";
    } else if (mandate.status === "paused") {
      state = "paused";
    } else if (now < windowStart) {
      state = "upcoming";
    } else if (now <= graceDeadline) {
      state = "due";
    } else if (now < windowEnd) {
      state = "active_window";
    } else {
      state = "missed";
    }

    schedule.push({
      periodIndex: idx,
      windowStartUnix: windowStart,
      windowEndUnix: windowEnd,
      graceDeadlineUnix: graceDeadline,
      maxChargeAtomic: mandate.maxPerPeriodAtomic,
      projectedCumulativeAtomic: projectedCumulative,
      protocolFeeAtomic: 0n,
      state,
    });
  }

  return schedule;
}

export function calculateProRataRefund(cycleAmountAtomic, periodStartUnix, periodEndUnix, cancelAtUnix) {
  const amount = validateOmniAmount(cycleAmountAtomic, "cycleAmountAtomic");
  const start = parseStrictBigInt(periodStartUnix, "periodStartUnix", { min: 0n, max: MAX_UINT_64 });
  const end = parseStrictBigInt(periodEndUnix, "periodEndUnix", { min: 1n, max: MAX_UINT_64 });
  const cancelAt = parseStrictBigInt(cancelAtUnix, "cancelAtUnix", { min: 0n, max: MAX_UINT_64 });

  if (end <= start) {
    throw new RangeError("periodEndUnix must be strictly greater than periodStartUnix");
  }

  const durationSeconds = end - start;
  let elapsedSeconds;
  let remainingSeconds;
  let subscriberRefundAtomic;
  let creatorEarnedAtomic;

  if (cancelAt <= start) {
    elapsedSeconds = 0n;
    remainingSeconds = durationSeconds;
    subscriberRefundAtomic = amount;
    creatorEarnedAtomic = 0n;
  } else if (cancelAt >= end) {
    elapsedSeconds = durationSeconds;
    remainingSeconds = 0n;
    subscriberRefundAtomic = 0n;
    creatorEarnedAtomic = amount;
  } else {
    elapsedSeconds = cancelAt - start;
    remainingSeconds = end - cancelAt;
    subscriberRefundAtomic = (amount * remainingSeconds) / durationSeconds;
    creatorEarnedAtomic = amount - subscriberRefundAtomic;
  }

  if (creatorEarnedAtomic + subscriberRefundAtomic !== amount) {
    throw new Error("pro-rata BigInt conservation invariant violated");
  }

  return {
    cycleAmountAtomic: amount,
    durationSeconds,
    elapsedSeconds,
    remainingSeconds,
    creatorEarnedAtomic,
    subscriberRefundAtomic,
    protocolFeeAtomic: 0n,
    conserved: creatorEarnedAtomic + subscriberRefundAtomic === amount,
  };
}

export function authorizeRenewalCharge(mandate, invoice, { nowUnix, explicitUserTap = false } = {}) {
  if (!mandate || typeof mandate !== "object") {
    throw new TypeError("mandate must be an object");
  }
  if (!invoice || typeof invoice !== "object") {
    throw new TypeError("invoice must be an object");
  }

  const now = parseStrictBigInt(nowUnix, "nowUnix", { min: 0n, max: MAX_UINT_64 });
  if (mandate.status === "paused") {
    throw new Error("subscription is paused; recurring charge blocked");
  }
  if (mandate.status === "cancelled") {
    throw new Error("subscription is permanently cancelled; recurring charge blocked");
  }
  if (mandate.status !== "active") {
    throw new Error(`unsupported subscription status: ${mandate.status}`);
  }

  if (invoice.mandateId !== mandate.mandateId) {
    throw new Error("invoice mandateId does not match mandate");
  }

  const amountAtomic = validateOmniAmount(invoice.amountAtomic, "invoice.amountAtomic");
  const periodIndex = parseStrictBigInt(invoice.periodIndex, "invoice.periodIndex", {
    min: 0n,
    max: BigInt(MAX_SETTLED_PERIODS_PER_SUBSCRIPTION - 1),
  });
  const billedAtUnix = parseStrictBigInt(invoice.billedAtUnix ?? now, "invoice.billedAtUnix", {
    min: 0n,
    max: MAX_UINT_64,
  });
  const dueByUnix = parseStrictBigInt(invoice.dueByUnix ?? now, "invoice.dueByUnix", {
    min: 0n,
    max: MAX_UINT_64,
  });

  if (dueByUnix < billedAtUnix) {
    throw new RangeError(`invoice dueByUnix (${dueByUnix}) must be >= billedAtUnix (${billedAtUnix})`);
  }
  if (now >= mandate.expiresAtUnix) {
    throw new Error(`subscription mandate expired at ${mandate.expiresAtUnix} (nowUnix=${now})`);
  }
  if (now < mandate.startUnix) {
    throw new Error(`subscription mandate has not started yet (startUnix=${mandate.startUnix}, nowUnix=${now})`);
  }
  if (now > dueByUnix) {
    throw new Error(`recurring invoice expired past dueByUnix ${dueByUnix} (nowUnix=${now})`);
  }

  if (amountAtomic > mandate.maxPerPeriodAtomic) {
    throw new Error(
      `invoice amount ${amountAtomic} exceeds mandate maxPerPeriodAtomic ${mandate.maxPerPeriodAtomic} (price hike blocked)`
    );
  }

  const nextCumulative = mandate.cumulativePaidAtomic + amountAtomic;
  if (nextCumulative > mandate.maxLifetimeAtomic) {
    throw new Error(
      `cumulative spend ${nextCumulative} would exceed mandate maxLifetimeAtomic ${mandate.maxLifetimeAtomic}`
    );
  }

  if (mandate.settledPeriods.some((p) => p === periodIndex)) {
    throw new Error(`billing periodIndex ${periodIndex} already settled (duplicate replay blocked)`);
  }
  if (
    mandate.settledPeriods.length >= MAX_SETTLED_PERIODS_PER_SUBSCRIPTION ||
    periodIndex >= mandate.maxRenewals
  ) {
    throw new Error("billing periodIndex exceeds maxRenewals or tracked period capacity");
  }

  const windowStart = periodWindowStart(mandate, periodIndex);
  if (windowStart >= mandate.expiresAtUnix) {
    throw new Error(
      `billing period ${periodIndex} window start (${windowStart}) is at or past mandate expiration (${mandate.expiresAtUnix})`
    );
  }
  if (now < windowStart) {
    throw new Error(
      `premature charge for period ${periodIndex}: nowUnix (${now}) < periodWindowStart (${windowStart})`
    );
  }

  if (!mandate.autoApproveUnderCap && !explicitUserTap) {
    throw new Error("explicitUserTap required when mandate.autoApproveUnderCap is false");
  }

  const remainingLifetimeCapAtomic = mandate.maxLifetimeAtomic - nextCumulative;
  const invoiceDigestHex = sha256Hex(
    [
      RECURRING_INVOICE_DOMAIN,
      `v=${RECURRING_INVOICE_VERSION}`,
      `id=${mandate.mandateId}`,
      `p=${periodIndex.toString()}`,
      `amt=${amountAtomic.toString()}`,
      `billed=${billedAtUnix.toString()}`,
      `due=${dueByUnix.toString()}`,
    ].join("\n")
  );

  const payment = {
    version: RECURRING_INVOICE_VERSION,
    mandateId: mandate.mandateId,
    periodIndex,
    amountAtomic,
    protocolFeeAtomic: 0n,
    creatorNetAtomic: amountAtomic,
    remainingLifetimeCapAtomic,
    settledAtUnix: now,
    windowStartUnix: windowStart,
    windowEndUnix: windowStart + mandate.periodSeconds,
    invoiceDigestHex,
  };

  const updatedMandate = {
    ...mandate,
    cumulativePaidAtomic: nextCumulative,
    settledPeriods: [...mandate.settledPeriods, periodIndex],
    settlementLog: [...mandate.settlementLog, payment],
  };

  return { mandate: updatedMandate, payment };
}

export function pauseMandate(mandate, nowUnix) {
  const now = parseStrictBigInt(nowUnix, "nowUnix", { min: 0n, max: MAX_UINT_64 });
  if (mandate.status === "cancelled") {
    throw new Error("cannot pause a permanently cancelled subscription");
  }
  if (mandate.status === "paused") {
    throw new Error("subscription is already paused");
  }
  return {
    ...mandate,
    status: "paused",
    pausedAtUnix: now,
  };
}

export function resumeMandate(mandate, nowUnix) {
  const now = parseStrictBigInt(nowUnix, "nowUnix", { min: 0n, max: MAX_UINT_64 });
  if (mandate.status === "cancelled") {
    throw new Error("cannot resume a permanently cancelled subscription");
  }
  if (now >= mandate.expiresAtUnix) {
    throw new Error("cannot resume an expired subscription mandate");
  }
  if (mandate.status === "active") {
    throw new Error("subscription is already active");
  }
  return {
    ...mandate,
    status: "active",
    pausedAtUnix: null,
  };
}

export function computeCancellationReceiptDigest(receipt) {
  const canonical = [
    SUBSCRIPTION_CANCEL_DOMAIN,
    `v=${receipt.version}`,
    `id=${receipt.mandateId}`,
    `sub=${receipt.subscriberAddress}`,
    `mer=${receipt.creatorAddress}`,
    `at=${receipt.cancelledAtUnix.toString()}`,
    `paid=${receipt.cumulativePaidAtomic.toString()}`,
    `cnt=${receipt.settledPeriodsCount.toString()}`,
    `refund=${(receipt.proRataRefund?.subscriberRefundAtomic ?? 0n).toString()}`,
  ].join("\n");
  return sha256Hex(canonical);
}

export function revokeMandateWithReceipt(mandate, nowUnix, reason = "subscriber_1click_revoke") {
  const now = parseStrictBigInt(nowUnix, "nowUnix", { min: 0n, max: MAX_UINT_64 });
  if (mandate.status === "cancelled") {
    throw new Error("subscription is already permanently cancelled");
  }
  const cleanReason = validatePrintableLabel(reason, MAX_SUBSCRIPTION_LABEL_LEN, "reason");

  // Compute pro-rata refund if an active settled period spans `now` and policy is `pro_rata`.
  let proRataRefund = null;
  if (mandate.cancellationPolicy === "pro_rata" && mandate.settlementLog.length > 0) {
    const activePayment = [...mandate.settlementLog]
      .reverse()
      .find((entry) => now >= entry.windowStartUnix && now < entry.windowEndUnix);
    if (activePayment) {
      proRataRefund = calculateProRataRefund(
        activePayment.amountAtomic,
        activePayment.windowStartUnix,
        activePayment.windowEndUnix,
        now
      );
    }
  }

  const baseReceipt = {
    version: SUBSCRIPTION_CANCEL_VERSION,
    domain: SUBSCRIPTION_CANCEL_DOMAIN,
    mandateId: mandate.mandateId,
    subscriberAddress: mandate.subscriberAddress,
    creatorAddress: mandate.creatorAddress,
    cancelledAtUnix: now,
    cumulativePaidAtomic: mandate.cumulativePaidAtomic,
    settledPeriodsCount: BigInt(mandate.settledPeriods.length),
    cancellationPolicy: mandate.cancellationPolicy,
    proRataRefund,
    reason: cleanReason,
    irrevocable: true,
    protocolFeeAtomic: 0n,
  };

  const receipt = Object.freeze({
    ...baseReceipt,
    receiptDigestHex: computeCancellationReceiptDigest(baseReceipt),
  });

  const updatedMandate = {
    ...mandate,
    status: "cancelled",
    pausedAtUnix: null,
    cancelledAtUnix: now,
    cancellationReceipt: receipt,
  };

  return { mandate: updatedMandate, receipt };
}

export function verifyCancellationReceipt(receipt, mandate) {
  if (!receipt || typeof receipt !== "object" || !mandate || typeof mandate !== "object") {
    return false;
  }
  if (receipt.version !== SUBSCRIPTION_CANCEL_VERSION) return false;
  if (receipt.domain !== SUBSCRIPTION_CANCEL_DOMAIN) return false;
  if (receipt.irrevocable !== true) return false;
  if (receipt.mandateId !== mandate.mandateId) return false;
  if (receipt.subscriberAddress !== mandate.subscriberAddress) return false;
  if (receipt.creatorAddress !== mandate.creatorAddress) return false;
  if (
    typeof receipt.cumulativePaidAtomic !== "bigint" ||
    receipt.cumulativePaidAtomic < 0n ||
    receipt.cumulativePaidAtomic > mandate.maxLifetimeAtomic
  ) {
    return false;
  }
  if (
    typeof receipt.settledPeriodsCount !== "bigint" ||
    receipt.settledPeriodsCount < 0n ||
    receipt.settledPeriodsCount > BigInt(MAX_SETTLED_PERIODS_PER_SUBSCRIPTION)
  ) {
    return false;
  }
  if (receipt.proRataRefund) {
    const r = receipt.proRataRefund;
    if (
      typeof r.creatorEarnedAtomic !== "bigint" ||
      typeof r.subscriberRefundAtomic !== "bigint" ||
      typeof r.cycleAmountAtomic !== "bigint" ||
      r.creatorEarnedAtomic < 0n ||
      r.subscriberRefundAtomic < 0n ||
      r.creatorEarnedAtomic + r.subscriberRefundAtomic !== r.cycleAmountAtomic ||
      r.protocolFeeAtomic !== 0n
    ) {
      return false;
    }
  }
  const expected = computeCancellationReceiptDigest(receipt);
  return receipt.receiptDigestHex === expected;
}

// ============================================================================
// 3. Canonical `mastercoin-draft://pay?` Mandate Link Generator & Parser
// ============================================================================

const ALLOWED_DRAFT_KEYS = new Set([
  "mode",
  "to",
  "net",
  "prop",
  "amt",
  "cap",
  "period",
  "grace",
  "max_renewals",
  "start",
  "exp",
  "auto",
  "cancel",
  "fee_bps",
  "plan",
  "mandate",
  "label",
]);

export function buildMandateDraftUri(source) {
  if (!source || typeof source !== "object") {
    throw new TypeError("source must be a plan or mandate object");
  }

  const network = validateNetwork(source.network ?? "mainnet");
  const to = validateAddress(source.creatorAddress, network, "creatorAddress");
  const prop = parseStrictBigInt(source.propertyId, "propertyId", { min: 1n, max: MAX_UINT_32 });
  const amt = validateOmniAmount(source.maxPerPeriodAtomic ?? source.perCycleAtomic, "amt");
  const cap = validateOmniAmount(source.maxLifetimeAtomic, "cap");
  if (cap < amt) {
    throw new RangeError("cap must be >= amt");
  }
  const period = parseStrictBigInt(source.periodSeconds, "periodSeconds", {
    min: MIN_SUBSCRIPTION_PERIOD_SECONDS,
    max: MAX_SUBSCRIPTION_PERIOD_SECONDS,
  });
  const maxGrace = period < MAX_GRACE_WINDOW_SECONDS ? period : MAX_GRACE_WINDOW_SECONDS;
  const grace = parseStrictBigInt(source.graceWindowSeconds ?? 0n, "graceWindowSeconds", {
    min: 0n,
    max: maxGrace,
  });
  const maxRenewals = parseStrictBigInt(source.maxRenewals ?? cap / amt, "maxRenewals", {
    min: 1n,
    max: BigInt(MAX_SETTLED_PERIODS_PER_SUBSCRIPTION),
  });
  const protocolFeeBps = parseStrictBigInt(source.protocolFeeBps ?? 0n, "protocolFeeBps", {
    min: 0n,
    max: 10000n,
  });
  if (protocolFeeBps !== 0n) {
    throw new RangeError("protocolFeeBps must be 0");
  }

  const cancel = source.cancellationPolicy ?? "pro_rata";
  if (!CANCELLATION_POLICIES.includes(cancel)) {
    throw new RangeError(`invalid cancellationPolicy: ${cancel}`);
  }
  const label = validatePrintableLabel(source.merchantLabel, MAX_SUBSCRIPTION_LABEL_LEN, "merchantLabel");
  const planId = source.planId ?? "custom";
  if (!PLAN_ID_RE.test(planId)) {
    throw new RangeError("invalid planId");
  }

  const auto = Boolean(source.autoApproveUnderCap ?? source.autoApproveDefault ?? true) ? "1" : "0";
  const pairs = [
    ["mode", "subscription"],
    ["to", to],
    ["net", network],
    ["prop", prop.toString()],
    ["amt", amt.toString()],
    ["cap", cap.toString()],
    ["period", period.toString()],
    ["grace", grace.toString()],
    ["max_renewals", maxRenewals.toString()],
  ];

  if (source.startUnix !== undefined && source.startUnix !== null) {
    const start = parseStrictBigInt(source.startUnix, "startUnix", { min: 0n, max: MAX_UINT_64 });
    pairs.push(["start", start.toString()]);
  }
  if (source.expiresAtUnix !== undefined && source.expiresAtUnix !== null) {
    const exp = parseStrictBigInt(source.expiresAtUnix, "expiresAtUnix", { min: 1n, max: MAX_UINT_64 });
    pairs.push(["exp", exp.toString()]);
  }

  pairs.push(["auto", auto]);
  pairs.push(["cancel", cancel]);
  pairs.push(["fee_bps", "0"]);
  pairs.push(["plan", planId]);

  if (source.mandateId) {
    pairs.push(["mandate", validateMandateId(source.mandateId, "mandateId")]);
  }
  pairs.push(["label", encodeURIComponent(label)]);

  const uri = `${DRAFT_PAY_PREFIX}${pairs.map(([k, v]) => `${k}=${v}`).join("&")}`;
  if (uri.length > MAX_DRAFT_URI_LEN) {
    throw new RangeError(`draft URI length ${uri.length} exceeds ${MAX_DRAFT_URI_LEN}`);
  }
  return uri;
}

export function parseMandateDraftUri(uri) {
  if (typeof uri !== "string" || uri.length === 0 || uri.length > MAX_DRAFT_URI_LEN) {
    throw new RangeError(`URI length must be in 1..=${MAX_DRAFT_URI_LEN}`);
  }
  if (CONTROL_CHAR_RE.test(uri) || /\s/.test(uri)) {
    throw new RangeError("URI must not contain whitespace or control characters");
  }
  if (uri.includes("#")) {
    throw new RangeError("URI must not contain fragment (#)");
  }
  if (!uri.startsWith(DRAFT_PAY_PREFIX)) {
    throw new RangeError(`URI must start with canonical prefix ${DRAFT_PAY_PREFIX}`);
  }

  const query = uri.slice(DRAFT_PAY_PREFIX.length);
  if (query.length === 0) {
    throw new RangeError("URI query must not be empty");
  }

  const params = new Map();
  for (const part of query.split("&")) {
    const eq = part.indexOf("=");
    if (eq <= 0 || eq === part.length - 1) {
      throw new RangeError(`malformed query parameter: '${part}'`);
    }
    const key = part.slice(0, eq);
    const value = part.slice(eq + 1);
    if (!ALLOWED_DRAFT_KEYS.has(key)) {
      throw new RangeError(`unknown parameter '${key}' in draft URI`);
    }
    if (params.has(key)) {
      throw new RangeError(`duplicate parameter '${key}' in draft URI`);
    }
    params.set(key, value);
  }

  if (params.get("mode") !== "subscription") {
    throw new RangeError("draft URI mode must be 'subscription'");
  }
  if (params.get("fee_bps") !== "0") {
    throw new RangeError("draft URI fee_bps must be '0' (0% protocol fee invariant)");
  }

  const network = validateNetwork(params.get("net"));
  const creatorAddress = validateAddress(params.get("to"), network, "to");
  const propertyId = parseStrictBigInt(params.get("prop"), "prop", { min: 1n, max: MAX_UINT_32 });
  const maxPerPeriodAtomic = validateOmniAmount(params.get("amt"), "amt");
  const maxLifetimeAtomic = validateOmniAmount(params.get("cap"), "cap");
  if (maxLifetimeAtomic < maxPerPeriodAtomic) {
    throw new RangeError("cap must be >= amt");
  }

  const periodSeconds = parseStrictBigInt(params.get("period"), "period", {
    min: MIN_SUBSCRIPTION_PERIOD_SECONDS,
    max: MAX_SUBSCRIPTION_PERIOD_SECONDS,
  });
  const maxGrace = periodSeconds < MAX_GRACE_WINDOW_SECONDS ? periodSeconds : MAX_GRACE_WINDOW_SECONDS;
  const graceWindowSeconds = parseStrictBigInt(params.get("grace") ?? "0", "grace", {
    min: 0n,
    max: maxGrace,
  });
  const maxRenewals = parseStrictBigInt(params.get("max_renewals"), "max_renewals", {
    min: 1n,
    max: BigInt(MAX_SETTLED_PERIODS_PER_SUBSCRIPTION),
  });

  const startUnix = params.has("start")
    ? parseStrictBigInt(params.get("start"), "start", { min: 0n, max: MAX_UINT_64 })
    : null;
  const expiresAtUnix = params.has("exp")
    ? parseStrictBigInt(params.get("exp"), "exp", { min: 1n, max: MAX_UINT_64 })
    : null;
  if (startUnix !== null && expiresAtUnix !== null && expiresAtUnix <= startUnix) {
    throw new RangeError("exp must be strictly greater than start");
  }

  const autoRaw = params.get("auto");
  if (autoRaw !== "0" && autoRaw !== "1") {
    throw new RangeError("auto must be '0' or '1'");
  }
  const autoApproveUnderCap = autoRaw === "1";

  const cancellationPolicy = params.get("cancel");
  if (!CANCELLATION_POLICIES.includes(cancellationPolicy)) {
    throw new RangeError(`invalid cancel policy: ${cancellationPolicy}`);
  }

  const planId = params.get("plan");
  if (typeof planId !== "string" || !PLAN_ID_RE.test(planId)) {
    throw new RangeError("invalid plan parameter");
  }

  const mandateId = params.has("mandate")
    ? validateMandateId(params.get("mandate"), "mandate")
    : null;

  let decodedLabel;
  try {
    decodedLabel = decodeURIComponent(params.get("label") ?? "");
  } catch {
    throw new RangeError("malformed percent-encoding in label");
  }
  const merchantLabel = validatePrintableLabel(decodedLabel, MAX_SUBSCRIPTION_LABEL_LEN, "label");

  return {
    scheme: "mastercoin-draft",
    action: "pay",
    mode: "subscription",
    network,
    creatorAddress,
    propertyId,
    maxPerPeriodAtomic,
    maxLifetimeAtomic,
    periodSeconds,
    graceWindowSeconds,
    maxRenewals,
    startUnix,
    expiresAtUnix,
    autoApproveUnderCap,
    cancellationPolicy,
    protocolFeeBps: 0n,
    planId,
    mandateId,
    merchantLabel,
  };
}

// ============================================================================
// 4. Creator/Merchant MRR Summary & Formula-Safe CSV Export
// ============================================================================

export function computeCreatorMrrSummary(mandates, { nowUnix = null } = {}) {
  if (!Array.isArray(mandates)) {
    throw new TypeError("mandates must be an array");
  }
  const now =
    nowUnix === null ? null : parseStrictBigInt(nowUnix, "nowUnix", { min: 0n, max: MAX_UINT_64 });

  let activeCount = 0;
  let pausedCount = 0;
  let cancelledCount = 0;
  let expiredCount = 0;
  let totalMrrAtomic = 0n;
  let totalArrAtomic = 0n;
  let totalCommittedCapAtomic = 0n;
  let totalCollectedAtomic = 0n;

  const byProperty = new Map();

  for (const m of mandates) {
    totalCollectedAtomic += m.cumulativePaidAtomic;
    const isExpired = now !== null && now >= m.expiresAtUnix;

    const bucketKey = `${m.network}:${m.propertyId.toString()}`;
    if (!byProperty.has(bucketKey)) {
      byProperty.set(bucketKey, {
        network: m.network,
        propertyId: m.propertyId,
        activeCount: 0,
        mrrAtomic: 0n,
        arrAtomic: 0n,
        collectedAtomic: 0n,
        committedCapAtomic: 0n,
        protocolFeesAtomic: 0n,
      });
    }
    const bucket = byProperty.get(bucketKey);
    bucket.collectedAtomic += m.cumulativePaidAtomic;

    if (m.status === "cancelled") {
      cancelledCount += 1;
      continue;
    }
    if (isExpired) {
      expiredCount += 1;
      continue;
    }
    if (m.status === "paused") {
      pausedCount += 1;
      continue;
    }
    if (m.status === "active") {
      activeCount += 1;
      const mrr = (m.maxPerPeriodAtomic * SECONDS_PER_MONTH_30D) / m.periodSeconds;
      const arr = (m.maxPerPeriodAtomic * MAX_SUBSCRIPTION_PERIOD_SECONDS) / m.periodSeconds;
      totalMrrAtomic += mrr;
      totalArrAtomic += arr;
      totalCommittedCapAtomic += m.maxLifetimeAtomic;

      bucket.activeCount += 1;
      bucket.mrrAtomic += mrr;
      bucket.arrAtomic += arr;
      bucket.committedCapAtomic += m.maxLifetimeAtomic;
    }
  }

  return {
    totalMandates: mandates.length,
    activeCount,
    pausedCount,
    cancelledCount,
    expiredCount,
    totalMrrAtomic,
    totalArrAtomic,
    totalCommittedCapAtomic,
    totalCollectedAtomic,
    protocolFeesAtomic: 0n,
    byProperty: [...byProperty.values()],
  };
}

const CSV_FORMULA_TRIGGER_RE = /^[\t\r\n ]*[=+\-@]|^[\t\r]/;

export function sanitizeCsvCell(value) {
  let str = value === null || value === undefined ? "" : String(value);
  // Normalize embedded CR/LF to single spaces to prevent row-splitting injection.
  str = str.replace(/\r\n|\r|\n/g, " ");
  if (CSV_FORMULA_TRIGGER_RE.test(str)) {
    str = `'${str}`;
  }
  if (/[",]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function exportMandatesCsv(mandates) {
  if (!Array.isArray(mandates)) {
    throw new TypeError("mandates must be an array");
  }
  const headers = [
    "mandate_id",
    "plan_id",
    "merchant_label",
    "network",
    "property_id",
    "status",
    "subscriber_address",
    "creator_address",
    "max_per_period_atomic",
    "max_lifetime_atomic",
    "cumulative_paid_atomic",
    "period_seconds",
    "settled_periods",
    "protocol_fee_bps",
    "cancellation_policy",
  ];
  const lines = [headers.join(",")];
  for (const m of mandates) {
    const row = [
      m.mandateId,
      m.planId,
      m.merchantLabel,
      m.network,
      m.propertyId.toString(),
      m.status,
      m.subscriberAddress,
      m.creatorAddress,
      m.maxPerPeriodAtomic.toString(),
      m.maxLifetimeAtomic.toString(),
      m.cumulativePaidAtomic.toString(),
      m.periodSeconds.toString(),
      String(m.settledPeriods.length),
      "0",
      m.cancellationPolicy,
    ];
    lines.push(row.map(sanitizeCsvCell).join(","));
  }
  return lines.join("\n");
}

// ============================================================================
// 5. Bounded Non-Custodial SubscriptionBook Controller
// ============================================================================

export class SubscriptionBook {
  constructor() {
    this._mandates = new Map();
  }

  get size() {
    return this._mandates.size;
  }

  registerMandate(mandate) {
    if (!mandate || typeof mandate !== "object") {
      throw new TypeError("mandate must be an object");
    }
    validateMandateId(mandate.mandateId, "mandateId");
    if (this._mandates.has(mandate.mandateId)) {
      throw new Error("duplicate mandateId already registered in SubscriptionBook");
    }
    if (this._mandates.size >= MAX_TRACKED_SUBSCRIPTIONS) {
      throw new Error(`SubscriptionBook capacity limit (${MAX_TRACKED_SUBSCRIPTIONS}) reached`);
    }
    this._mandates.set(mandate.mandateId, mandate);
    return mandate;
  }

  get(mandateId) {
    return this._mandates.get(mandateId) ?? null;
  }

  list() {
    return [...this._mandates.values()];
  }

  pause(mandateId, nowUnix) {
    const current = this._mandates.get(mandateId);
    if (!current) throw new Error("unknown mandateId in SubscriptionBook");
    const next = pauseMandate(current, nowUnix);
    this._mandates.set(mandateId, next);
    return next;
  }

  resume(mandateId, nowUnix) {
    const current = this._mandates.get(mandateId);
    if (!current) throw new Error("unknown mandateId in SubscriptionBook");
    const next = resumeMandate(current, nowUnix);
    this._mandates.set(mandateId, next);
    return next;
  }

  authorizeCharge(invoice, options) {
    const current = this._mandates.get(invoice?.mandateId);
    if (!current) throw new Error("unknown mandateId in SubscriptionBook");
    const result = authorizeRenewalCharge(current, invoice, options);
    this._mandates.set(current.mandateId, result.mandate);
    return result;
  }

  revokeWithReceipt(mandateId, nowUnix, reason) {
    const current = this._mandates.get(mandateId);
    if (!current) throw new Error("unknown mandateId in SubscriptionBook");
    const result = revokeMandateWithReceipt(current, nowUnix, reason);
    this._mandates.set(mandateId, result.mandate);
    return result;
  }

  mrrSummary(options) {
    return computeCreatorMrrSummary(this.list(), options);
  }

  exportCsv() {
    return exportMandatesCsv(this.list());
  }
}
