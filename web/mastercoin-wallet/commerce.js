// Mastercoin Commerce Checkout & Offline Selective-Disclosure Receipt Verifier.
// Zero external dependencies, zero network calls, zero DOM mutation at import time.
// Pure-ESM module usable in both Node.js tests and the Mastercoin PWA Web Wallet.

export const MAINNET_EXODUS_ADDRESS = "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P";
export const TESTNET_EXODUS_ADDRESS = "mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv";
export const RETIRED_PREFIXES = Object.freeze(["mscp1", "tmscp1", "mscq1", "mscpool1"]);
export const VALID_NETWORKS = Object.freeze(["mainnet", "signet", "testnet", "regtest"]);

export const MAX_URI_LEN = 2048;
export const MAX_TEXT_FIELD_LEN = 256;
export const MAX_I64 = 9223372036854775807n;
export const WILLETS_PER_UNIT = 100000000n;
export const MAX_EXPIRY_UNIX = 4102444800n; // 2100-01-01T00:00:00Z
export const ESCROW_TIMEOUT_MIN_BLOCKS = 6;
export const ESCROW_TIMEOUT_MAX_BLOCKS = 100800;
export const MAX_ARBITER_FEE_BPS = 1000; // 10% ceiling
export const MAX_SUBSCRIPTION_RENEWALS = 4096;
export const MIN_SUBSCRIPTION_PERIOD_SECONDS = 60;
export const MAX_SUBSCRIPTION_PERIOD_SECONDS = 31536000;
export const MAX_WITNESS_PREFIX_ENTRIES = 50000;
export const MAX_RECEIPT_SPLITS = 64;

export const COMMERCE_URI_CS_DOMAIN = "Mastercoin:CommerceLinkCS:v1\0";
export const LEAF_CHAIN_HASH_LABEL = "msc-chain-hash-v1\n";

export const TRUST_SIGNED_LINK = "signed_commerce_link";
export const TRUST_UNVERIFIED_DRAFT = "unverified_draft";
export const TRUST_LABEL_SIGNED = "Signed Commerce Link";
export const TRUST_LABEL_DRAFT = "Unverified Merchant Draft";

const utf8Encoder = new TextEncoder();

// ---------------------------------------------------------------------------
// Pure-JS SHA-256 (FIPS 180-4) & Constant-Time / Hex Helpers
// ---------------------------------------------------------------------------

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

function rotr32(x, n) {
  return (x >>> n) | (x << (32 - n));
}

export function sha256(input) {
  const bytes = input instanceof Uint8Array ? input : utf8Encoder.encode(String(input));
  const bitLen = bytes.length * 8;
  const withPad = new Uint8Array(((bytes.length + 9 + 63) >> 6) << 6);
  withPad.set(bytes);
  withPad[bytes.length] = 0x80;
  const view = new DataView(withPad.buffer);
  view.setUint32(withPad.length - 4, bitLen >>> 0);
  view.setUint32(withPad.length - 8, Math.floor(bitLen / 0x100000000));

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  for (let i = 0; i < withPad.length; i += 64) {
    for (let t = 0; t < 16; t += 1) {
      w[t] = view.getUint32(i + t * 4);
    }
    for (let t = 16; t < 64; t += 1) {
      const s0 = rotr32(w[t - 15], 7) ^ rotr32(w[t - 15], 18) ^ (w[t - 15] >>> 3);
      const s1 = rotr32(w[t - 2], 17) ^ rotr32(w[t - 2], 19) ^ (w[t - 2] >>> 10);
      w[t] = (w[t - 16] + s0 + w[t - 7] + s1) >>> 0;
    }
    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;
    for (let t = 0; t < 64; t += 1) {
      const S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + SHA256_K[t] + w[t]) >>> 0;
      const S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g;
      g = f;
      f = e;
      e = (d + t1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (t1 + t2) >>> 0;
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

  const out = new Uint8Array(32);
  const ov = new DataView(out.buffer);
  ov.setUint32(0, h0);
  ov.setUint32(4, h1);
  ov.setUint32(8, h2);
  ov.setUint32(12, h3);
  ov.setUint32(16, h4);
  ov.setUint32(20, h5);
  ov.setUint32(24, h6);
  ov.setUint32(28, h7);
  return out;
}

export function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function sha256Hex(input) {
  return bytesToHex(sha256(input));
}

export function hexToBytes(hex, { expectedBytes = null, strictLower = false } = {}) {
  if (typeof hex !== "string") {
    throw new Error("Expected hex string");
  }
  const pattern = strictLower ? /^[0-9a-f]+$/ : /^[0-9a-fA-F]+$/;
  if (hex.length === 0 || hex.length % 2 !== 0 || !pattern.test(hex)) {
    throw new Error("Malformed hex string");
  }
  const len = hex.length / 2;
  if (expectedBytes !== null && len !== expectedBytes) {
    throw new Error(`Expected ${expectedBytes} bytes of hex, got ${len}`);
  }
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i += 1) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function ctEqualStrings(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function assertNoControlChars(str, field) {
  if (typeof str !== "string") {
    throw new Error(`${field} must be a string`);
  }
  for (let i = 0; i < str.length; i += 1) {
    const code = str.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      throw new Error(`${field} contains forbidden control character`);
    }
  }
}

// ---------------------------------------------------------------------------
// Exact BigInt 8-Decimal Atomic Arithmetic
// ---------------------------------------------------------------------------

export function parseExactAtomicDecimal(raw, fieldName = "amount") {
  if (typeof raw !== "string") {
    throw new Error(`${fieldName} must be an 8-decimal string`);
  }
  const s = raw.trim();
  if (!/^\d+(?:\.\d{1,8})?$/.test(s)) {
    throw new Error(`Invalid positive 8-decimal ${fieldName}: ${raw}`);
  }
  const [wholeStr, fracRaw = ""] = s.split(".");
  const total = BigInt(wholeStr) * WILLETS_PER_UNIT + BigInt(fracRaw.padEnd(8, "0"));
  if (total <= 0n) {
    throw new Error(`${fieldName} must be strictly greater than zero`);
  }
  if (total > MAX_I64) {
    throw new Error(`${fieldName} exceeds i64::MAX atomic units`);
  }
  return total;
}

export function parseExactAtomicInt(raw, fieldName = "amount", { allowZero = false } = {}) {
  let val;
  if (typeof raw === "bigint") {
    val = raw;
  } else if (typeof raw === "number") {
    if (!Number.isSafeInteger(raw) || raw < 0) {
      throw new Error(`${fieldName} must be a non-negative exact integer`);
    }
    val = BigInt(raw);
  } else if (typeof raw === "string") {
    const s = raw.trim();
    if (!/^\d+$/.test(s)) {
      throw new Error(`${fieldName} must be a base-10 integer string`);
    }
    val = BigInt(s);
  } else {
    throw new Error(`${fieldName} must be an exact integer`);
  }
  if (!allowZero && val <= 0n) {
    throw new Error(`${fieldName} must be greater than zero`);
  }
  if (val < 0n) {
    throw new Error(`${fieldName} cannot be negative`);
  }
  if (val > MAX_I64) {
    throw new Error(`${fieldName} exceeds i64::MAX atomic units`);
  }
  return val;
}

export function formatAtomicAmount(atomic) {
  const v = typeof atomic === "bigint" ? atomic : BigInt(atomic);
  const neg = v < 0n;
  const abs = neg ? -v : v;
  const whole = abs / WILLETS_PER_UNIT;
  const frac = (abs % WILLETS_PER_UNIT).toString().padStart(8, "0");
  return `${neg ? "-" : ""}${whole.toString()}.${frac}`;
}

// ---------------------------------------------------------------------------
// Address, Exodus, Retired-Prefix & Network Guards
// ---------------------------------------------------------------------------

export function assertNotExodusOrRetired(value, fieldName = "address") {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new Error(`${fieldName} must be a non-empty string`);
  }
  const s = value.trim();
  assertNoControlChars(s, fieldName);
  const lower = s.toLowerCase();

  if (
    s === MAINNET_EXODUS_ADDRESS ||
    s === TESTNET_EXODUS_ADDRESS ||
    lower === MAINNET_EXODUS_ADDRESS.toLowerCase() ||
    lower === TESTNET_EXODUS_ADDRESS.toLowerCase()
  ) {
    throw new Error(`Exodus address (${s}) is forbidden as a payment recipient`);
  }

  for (const prefix of RETIRED_PREFIXES) {
    if (lower.startsWith(prefix)) {
      throw new Error(`Retired address prefix '${prefix}' is rejected fail-closed`);
    }
  }
}

export function inferAddressNetwork(addr) {
  assertNotExodusOrRetired(addr, "recipient address");
  const s = addr.trim();
  const lower = s.toLowerCase();

  if (lower.startsWith("bc1q") || lower.startsWith("bc1p")) {
    if (s !== lower && s !== s.toUpperCase()) {
      throw new Error("Mixed-case Bech32/Bech32m address rejected");
    }
    if (s.length < 42 || s.length > 90) {
      throw new Error("Invalid mainnet Bech32 address length");
    }
    return "mainnet";
  }
  if (lower.startsWith("tb1q") || lower.startsWith("tb1p")) {
    if (s !== lower && s !== s.toUpperCase()) {
      throw new Error("Mixed-case Bech32/Bech32m address rejected");
    }
    if (s.length < 42 || s.length > 90) {
      throw new Error("Invalid testnet/signet Bech32 address length");
    }
    return "testnet_or_signet";
  }
  if (lower.startsWith("bcrt1q") || lower.startsWith("bcrt1p")) {
    if (s !== lower && s !== s.toUpperCase()) {
      throw new Error("Mixed-case Bech32/Bech32m address rejected");
    }
    if (s.length < 44 || s.length > 90) {
      throw new Error("Invalid regtest Bech32 address length");
    }
    return "regtest";
  }
  if (lower.startsWith("smsc1")) {
    if (s !== lower) throw new Error("Mixed-case smsc1 address rejected");
    if (s.length < 20 || s.length > 256 || !/^smsc1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]+$/.test(s)) {
      throw new Error("Malformed Signet smsc1 private address");
    }
    return "signet";
  }
  if (lower.startsWith("msc1")) {
    if (s !== lower) throw new Error("Mixed-case msc1 address rejected");
    if (s.length < 20 || s.length > 256 || !/^msc1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]+$/.test(s)) {
      throw new Error("Malformed mainnet msc1 private address");
    }
    return "mainnet";
  }
  if (lower.startsWith("rmsc1")) {
    if (s !== lower) throw new Error("Mixed-case rmsc1 address rejected");
    if (s.length < 20 || s.length > 256 || !/^rmsc1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]+$/.test(s)) {
      throw new Error("Malformed regtest rmsc1 private address");
    }
    return "regtest";
  }
  if (/^[13][1-9A-HJ-NP-Za-km-z]{25,34}$/.test(s)) {
    return "mainnet";
  }
  if (/^[mn2][1-9A-HJ-NP-Za-km-z]{25,34}$/.test(s)) {
    return "testnet_or_signet";
  }
  throw new Error(`Unsupported or malformed Mastercoin/Bitcoin address: ${s}`);
}

export function isNetworkCompatible(inferredNet, targetNet) {
  const target = normalizeNetwork(targetNet);
  if (inferredNet === target) return true;
  if (inferredNet === "testnet_or_signet" && (target === "signet" || target === "testnet" || target === "regtest")) {
    return true;
  }
  return false;
}

export function normalizeNetwork(net) {
  if (typeof net !== "string") {
    throw new Error("Network must be a string");
  }
  const n = net.trim().toLowerCase();
  if (!VALID_NETWORKS.includes(n)) {
    throw new Error(`Unsupported network '${net}' (expected one of: ${VALID_NETWORKS.join(", ")})`);
  }
  return n;
}

function validateCompressedPubkeyHex(hex, fieldName) {
  assertNotExodusOrRetired(hex, fieldName);
  const s = hex.trim().toLowerCase();
  if (!/^(?:02|03)[0-9a-f]{64}$/.test(s)) {
    throw new Error(`${fieldName} must be a 33-byte compressed secp256k1 pubkey hex`);
  }
  return s;
}

function validateDerSigHex(hex) {
  if (typeof hex !== "string") {
    throw new Error("Signature 'sig' must be a hex string");
  }
  const s = hex.trim().toLowerCase();
  if (!/^[0-9a-f]+$/.test(s) || s.length < 16 || s.length > 146 || s.length % 2 !== 0) {
    throw new Error("Malformed DER signature hex length or encoding");
  }
  const bytes = hexToBytes(s, { strictLower: true });
  if (bytes[0] !== 0x30 || bytes[1] !== bytes.length - 2) {
    throw new Error("Malformed DER signature sequence header");
  }
  if (bytes[2] !== 0x02) {
    throw new Error("Malformed DER signature R integer tag");
  }
  const rLen = bytes[3];
  if (rLen === 0 || 4 + rLen + 2 >= bytes.length) {
    throw new Error("Malformed DER signature R length");
  }
  const sTagIdx = 4 + rLen;
  if (bytes[sTagIdx] !== 0x02) {
    throw new Error("Malformed DER signature S integer tag");
  }
  const sLen = bytes[sTagIdx + 1];
  if (sLen === 0 || sTagIdx + 2 + sLen !== bytes.length) {
    throw new Error("Malformed DER signature S length");
  }
  return s;
}

export function computeCommerceLinkChecksum(uriBeforeCs) {
  assertNoControlChars(uriBeforeCs, "URI");
  const domainBytes = utf8Encoder.encode(COMMERCE_URI_CS_DOMAIN);
  const bodyBytes = utf8Encoder.encode(uriBeforeCs);
  const preimage = new Uint8Array(domainBytes.length + bodyBytes.length);
  preimage.set(domainBytes, 0);
  preimage.set(bodyBytes, domainBytes.length);
  return bytesToHex(sha256(preimage).subarray(0, 4));
}

function parseQueryPairs(rawQuery) {
  const params = new Map();
  if (!rawQuery) return params;
  for (const pair of rawQuery.split("&")) {
    if (!pair) {
      throw new Error("Empty query parameter segment rejected");
    }
    const eqIdx = pair.indexOf("=");
    if (eqIdx <= 0) {
      throw new Error(`Malformed query parameter: ${pair}`);
    }
    const rawKey = pair.slice(0, eqIdx);
    const rawVal = pair.slice(eqIdx + 1);
    let key;
    let val;
    try {
      key = decodeURIComponent(rawKey.replace(/\+/g, " "));
      val = decodeURIComponent(rawVal.replace(/\+/g, " "));
    } catch (_) {
      throw new Error("Malformed percent-encoding in URI query");
    }
    assertNoControlChars(key, "query key");
    assertNoControlChars(val, "query value");
    const lowerKey = key.toLowerCase();
    if (params.has(lowerKey)) {
      throw new Error(`Duplicate query parameter rejected: ${key}`);
    }
    if (lowerKey.startsWith("req-")) {
      throw new Error(`Unsupported critical BIP-21 parameter: ${key}`);
    }
    params.set(lowerKey, val);
  }
  return params;
}

function parseAmountParam(params) {
  const amtRaw = params.get("amt");
  const amountRaw = params.get("amount");
  if (amtRaw === undefined && amountRaw === undefined) {
    throw new Error("Missing required payment amount ('amt' or 'amount')");
  }
  let amtBig = null;
  let amountBig = null;
  if (amtRaw !== undefined) {
    amtBig = amtRaw.includes(".")
      ? parseExactAtomicDecimal(amtRaw, "amt")
      : parseExactAtomicInt(amtRaw, "amt");
  }
  if (amountRaw !== undefined) {
    amountBig = parseExactAtomicDecimal(amountRaw, "amount");
  }
  if (amtBig !== null && amountBig !== null && amtBig !== amountBig) {
    throw new Error("Conflicting 'amt' and 'amount' parameters rejected");
  }
  return amtBig ?? amountBig;
}

// ---------------------------------------------------------------------------
// 1. Commerce URI Inspector (mastercoin://pay, mastercoin://escrow, mastercoin-draft://pay)
// ---------------------------------------------------------------------------

export function inspectCommerceUri(rawUri, options = {}) {
  try {
    if (typeof rawUri !== "string" || rawUri.trim().length === 0) {
      throw new Error("Commerce URI must be a non-empty string");
    }
    const trimmed = rawUri.trim();
    if (trimmed.length > MAX_URI_LEN) {
      throw new Error(`Commerce URI exceeds ${MAX_URI_LEN}-byte limit`);
    }
    assertNoControlChars(trimmed, "URI");

    const activeNetwork = normalizeNetwork(options.activeNetwork ?? "signet");
    const nowUnix = BigInt(
      options.nowUnix !== undefined ? options.nowUnix : Math.floor(Date.now() / 1000)
    );

    let scheme;
    let kind;
    let isDraft = false;
    let query;

    if (trimmed.startsWith("mastercoin://pay?")) {
      scheme = "mastercoin";
      kind = "pay";
      query = trimmed.slice("mastercoin://pay?".length);
    } else if (trimmed.startsWith("mastercoin://escrow?")) {
      scheme = "mastercoin";
      kind = "escrow";
      query = trimmed.slice("mastercoin://escrow?".length);
    } else if (trimmed.startsWith("mastercoin-draft://pay?")) {
      scheme = "mastercoin-draft";
      kind = "pay";
      isDraft = true;
      query = trimmed.slice("mastercoin-draft://pay?".length);
    } else if (trimmed.startsWith("mastercoin-draft://escrow?")) {
      scheme = "mastercoin-draft";
      kind = "escrow";
      isDraft = true;
      query = trimmed.slice("mastercoin-draft://escrow?".length);
    } else {
      throw new Error(
        "Unsupported URI prefix (expected mastercoin://pay?, mastercoin://escrow?, or mastercoin-draft://pay?)"
      );
    }

    const params = parseQueryPairs(query);

    // Zero-tollman check if protocol fee param is present
    const protoFeeRaw = params.get("protocol_fee_bps") ?? params.get("protocolfeebps");
    if (protoFeeRaw !== undefined) {
      if (!/^\d+$/.test(protoFeeRaw) || Number(protoFeeRaw) !== 0) {
        throw new Error(`Zero-tollman violation: protocolFeeBps=${protoFeeRaw} != 0`);
      }
    }

    // Recipient / address checks (Exodus + retired prefixes + network match)
    const recipient =
      params.get("recipient") ??
      params.get("to_addr") ??
      params.get("addr") ??
      params.get("address") ??
      null;
    let inferredRecipientNet = null;
    if (recipient !== null) {
      inferredRecipientNet = inferAddressNetwork(recipient);
    }

    // Merchant pubkey check (also checks retired prefixes / Exodus)
    const pkRaw = params.get("pk");
    let merchantPubkey = null;
    if (pkRaw !== undefined) {
      merchantPubkey = validateCompressedPubkeyHex(pkRaw, "merchant pubkey (pk)");
    }

    // Network validation & active-wallet network guard
    const netRaw = params.get("net") ?? params.get("network");
    let uriNetwork;
    if (netRaw !== undefined) {
      uriNetwork = normalizeNetwork(netRaw);
    } else if (isDraft && inferredRecipientNet !== null) {
      uriNetwork =
        inferredRecipientNet === "testnet_or_signet" ? activeNetwork : inferredRecipientNet;
    } else {
      throw new Error("Missing required 'net' network parameter");
    }

    if (uriNetwork !== activeNetwork) {
      throw new Error(
        `Network mismatch: URI targets '${uriNetwork}' but active wallet network is '${activeNetwork}'`
      );
    }
    if (inferredRecipientNet !== null && !isNetworkCompatible(inferredRecipientNet, uriNetwork)) {
      throw new Error(
        `Recipient address network (${inferredRecipientNet}) mismatches URI network (${uriNetwork})`
      );
    }

    // Asset
    const asset = (params.get("asset") ?? (isDraft ? "MSC" : "")).trim();
    if (!asset || asset.length > 32 || !/^[A-Za-z0-9._:-]+$/.test(asset)) {
      throw new Error("Missing or invalid 'asset' identifier");
    }
    assertNotExodusOrRetired(asset, "asset");

    // Exact BigInt amount
    const amountAtomic = parseAmountParam(params);

    // Rails
    const railsRaw = params.get("rails") ?? "";
    const rails = railsRaw
      ? railsRaw
          .split(",")
          .map((r) => r.trim())
          .filter(Boolean)
      : [];
    for (const r of rails) {
      assertNotExodusOrRetired(r, "rail");
    }

    // Memo
    const memo = params.get("memo") ?? null;
    if (memo !== null && memo.length > MAX_TEXT_FIELD_LEN) {
      throw new Error(`Memo exceeds ${MAX_TEXT_FIELD_LEN} characters`);
    }

    // Expiry
    const expRaw = params.get("exp");
    let expiryUnix = null;
    if (expRaw !== undefined) {
      const expVal = parseExactAtomicInt(expRaw, "exp");
      if (expVal > MAX_EXPIRY_UNIX) {
        throw new Error("Expiry timestamp exceeds 2100-01-01 ceiling");
      }
      if (nowUnix > expVal) {
        throw new Error(`Commerce link expired at unix ${expVal.toString()}`);
      }
      expiryUnix = expVal.toString();
    }

    // Escrow vs Pay specific checks
    let escrow = null;
    if (kind === "escrow") {
      const arbRaw = params.get("arb");
      const toRaw = params.get("to");
      const feeRaw = params.get("fee");
      if (!arbRaw || !toRaw || feeRaw === undefined) {
        throw new Error("Escrow URI requires 'arb', 'to' (timeout blocks), and 'fee' (arbiter bps)");
      }
      const arbiterPubkey = validateCompressedPubkeyHex(arbRaw, "arbiter pubkey (arb)");
      if (merchantPubkey && arbiterPubkey === merchantPubkey) {
        throw new Error("Self-arbitration rejected: arbiter pubkey equals merchant pubkey");
      }
      if (!/^\d+$/.test(toRaw)) {
        throw new Error("Escrow timeout 'to' must be an integer block count");
      }
      const timeoutBlocks = Number(toRaw);
      if (
        !Number.isSafeInteger(timeoutBlocks) ||
        timeoutBlocks < ESCROW_TIMEOUT_MIN_BLOCKS ||
        timeoutBlocks > ESCROW_TIMEOUT_MAX_BLOCKS
      ) {
        throw new Error(
          `Escrow timeout ${timeoutBlocks} outside ${ESCROW_TIMEOUT_MIN_BLOCKS}..=${ESCROW_TIMEOUT_MAX_BLOCKS} blocks`
        );
      }
      if (!/^\d+$/.test(feeRaw)) {
        throw new Error("Escrow arbiter 'fee' must be an integer in basis points");
      }
      const arbiterFeeBps = Number(feeRaw);
      if (!Number.isSafeInteger(arbiterFeeBps) || arbiterFeeBps < 0 || arbiterFeeBps > MAX_ARBITER_FEE_BPS) {
        throw new Error(`Escrow arbiter fee ${arbiterFeeBps} bps exceeds 0..=${MAX_ARBITER_FEE_BPS} cap`);
      }
      const arbiterFeeAtomic = (amountAtomic * BigInt(arbiterFeeBps)) / 10000n;
      const netToMerchantAtomic = amountAtomic - arbiterFeeAtomic;
      escrow = {
        arbiterPubkey,
        timeoutBlocks,
        arbiterFeeBps,
        arbiterFeeAtomic: arbiterFeeAtomic.toString(),
        arbiterFeeFormatted: formatAtomicAmount(arbiterFeeAtomic),
        netToMerchantAtomic: netToMerchantAtomic.toString(),
        netToMerchantFormatted: formatAtomicAmount(netToMerchantAtomic),
      };
    } else {
      if (params.has("arb") || params.has("to") || params.has("fee")) {
        throw new Error("Escrow parameters ('arb', 'to', 'fee') are forbidden on pay URIs");
      }
    }

    const warnings = [];
    let trustClass;
    let trustLabel;
    let isSigned;
    let checksum = null;
    let signatureHex = null;

    if (isDraft) {
      if (!recipient && !merchantPubkey) {
        throw new Error("Merchant draft requires a 'recipient' address or 'pk' pubkey");
      }
      trustClass = TRUST_UNVERIFIED_DRAFT;
      trustLabel = TRUST_LABEL_DRAFT;
      isSigned = false;
      warnings.push(
        "Unverified Merchant Draft: unsigned link without cryptographic merchant signature. Verify recipient and amount out-of-band before paying."
      );
    } else {
      // Signed Commerce Link (`mastercoin://pay?` / `mastercoin://escrow?`)
      if (!merchantPubkey) {
        throw new Error("Signed commerce link missing required 'pk' merchant pubkey");
      }
      if (rails.length === 0) {
        throw new Error("Signed commerce link missing required 'rails' parameter");
      }
      if (expiryUnix === null) {
        throw new Error("Signed commerce link missing required 'exp' expiry timestamp");
      }
      const sigRaw = params.get("sig");
      if (!sigRaw) {
        throw new Error("Signed commerce link missing required 'sig' DER signature");
      }
      signatureHex = validateDerSigHex(sigRaw);

      const csRaw = params.get("cs");
      if (!csRaw || !/^[0-9a-f]{8}$/.test(csRaw)) {
        throw new Error("Signed commerce link missing or malformed 8-hex 'cs' checksum");
      }
      const csSuffix = `&cs=${csRaw}`;
      if (!trimmed.endsWith(csSuffix)) {
        throw new Error("Checksum parameter 'cs' must be the final query parameter");
      }
      const uriBeforeCs = trimmed.slice(0, trimmed.length - csSuffix.length);
      const expectedCs = computeCommerceLinkChecksum(uriBeforeCs);
      if (!ctEqualStrings(csRaw, expectedCs)) {
        throw new Error(
          `Commerce link checksum mismatch (got ${csRaw}, expected ${expectedCs})`
        );
      }
      checksum = csRaw;
      trustClass = TRUST_SIGNED_LINK;
      trustLabel = TRUST_LABEL_SIGNED;
      isSigned = true;
    }

    return {
      ok: true,
      kind,
      scheme,
      trustClass,
      trustLabel,
      isSigned,
      network: uriNetwork,
      asset,
      amountAtomic: amountAtomic.toString(),
      amountFormatted: formatAtomicAmount(amountAtomic),
      protocolFeeBps: 0,
      recipient,
      merchantPubkey,
      rails,
      expiryUnix,
      memo,
      checksum,
      signatureHex,
      escrow,
      warnings,
    };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

// ---------------------------------------------------------------------------
// 2. Subscription Mandate Inspector
// ---------------------------------------------------------------------------

function parseSubscriptionInput(input) {
  if (typeof input === "object" && input !== null && !Array.isArray(input)) {
    return { obj: input, fromDraftUri: false };
  }
  if (typeof input !== "string" || input.trim().length === 0) {
    throw new Error("Subscription mandate must be a JSON string, object, or subscribe URI");
  }
  const trimmed = input.trim();
  if (trimmed.startsWith("mastercoin://subscribe?") || trimmed.startsWith("mastercoin-draft://subscribe?")) {
    if (trimmed.length > MAX_URI_LEN) {
      throw new Error(`Subscription URI exceeds ${MAX_URI_LEN}-byte limit`);
    }
    assertNoControlChars(trimmed, "subscription URI");
    const isDraft = trimmed.startsWith("mastercoin-draft://");
    const q = trimmed.slice(trimmed.indexOf("?") + 1);
    const params = parseQueryPairs(q);
    const feeStr = params.get("protocolfeebps") ?? params.get("protocol_fee_bps");
    const obj = {
      network: params.get("net") ?? params.get("network"),
      asset: params.get("asset") ?? "MSC",
      merchantLabel: params.get("merchant") ?? params.get("label") ?? "",
      merchantAddress: params.get("recipient") ?? params.get("merchant_address") ?? undefined,
      merchantPubkey: params.get("pk") ?? undefined,
      protocolFeeBps: feeStr !== undefined && /^\d+$/.test(feeStr) ? Number(feeStr) : undefined,
      perCycleCapAtomic: params.get("per_cycle_cap_atomic") ?? params.get("percyclecapatomic") ?? params.get("amt"),
      lifetimeCapAtomic: params.get("lifetime_cap_atomic") ?? params.get("lifetimecapatomic"),
      maxRenewals: params.get("max_renewals") ?? params.get("maxrenewals"),
      periodSeconds: params.get("period_seconds") ?? params.get("periodseconds"),
      sig: params.get("sig"),
      cs: params.get("cs"),
    };
    return { obj, fromDraftUri: isDraft, rawUri: trimmed };
  }

  let parsed;
  try {
    parsed = JSON.parse(trimmed);
  } catch (_) {
    throw new Error("Malformed subscription mandate JSON");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error("Subscription mandate JSON must be an object");
  }
  return { obj: parsed, fromDraftUri: false };
}

export function computeSubscriptionMandateDigest(summary) {
  const canonical = [
    String(summary.network ?? ""),
    String(summary.asset ?? ""),
    String(summary.merchantLabel ?? ""),
    String(summary.merchantAddress ?? ""),
    String(summary.merchantPubkey ?? ""),
    String(summary.protocolFeeBps ?? 0),
    String(summary.perCycleCapAtomic ?? ""),
    String(summary.lifetimeCapAtomic ?? ""),
    String(summary.maxRenewals ?? ""),
    summary.periodSeconds === null || summary.periodSeconds === undefined
      ? ""
      : String(summary.periodSeconds),
  ].join("\x1f");
  const prefix = utf8Encoder.encode("Mastercoin:SubscriptionMandateDigest:v1\0");
  const body = utf8Encoder.encode(canonical);
  const preimage = new Uint8Array(prefix.length + body.length);
  preimage.set(prefix, 0);
  preimage.set(body, prefix.length);
  return sha256Hex(preimage);
}

function isConsumedByOption(consumedMandates, mandateDigest, mandateId) {
  if (!consumedMandates) return false;
  if (consumedMandates instanceof Set) {
    if (consumedMandates.has(mandateDigest)) return true;
    if (mandateId !== null && consumedMandates.has(mandateId)) return true;
    return false;
  }
  if (Array.isArray(consumedMandates)) {
    for (const item of consumedMandates) {
      if (typeof item !== "string") continue;
      if (ctEqualStrings(item, mandateDigest)) return true;
      if (mandateId !== null && ctEqualStrings(item, mandateId)) return true;
    }
    return false;
  }
  if (typeof consumedMandates === "object" && typeof consumedMandates.has === "function") {
    return Boolean(consumedMandates.has({ mandateDigest, mandateId }));
  }
  return false;
}

export function createMandateReplayGuard({ maxEntries = 256 } = {}) {
  if (!Number.isInteger(maxEntries) || maxEntries < 1) {
    throw new RangeError("maxEntries must be a positive integer");
  }
  const digestOrder = [];
  const consumedDigests = new Set();
  const idOrder = [];
  const consumedIds = new Set();

  function recordBounded(set, order, val) {
    if (typeof val !== "string" || val.length === 0 || set.has(val)) return;
    if (order.length >= maxEntries) {
      const oldest = order.shift();
      set.delete(oldest);
    }
    set.add(val);
    order.push(val);
  }

  return {
    has({ mandateDigest = null, mandateId = null } = {}) {
      if (typeof mandateDigest === "string" && consumedDigests.has(mandateDigest)) return true;
      if (typeof mandateId === "string" && mandateId.length > 0 && consumedIds.has(mandateId)) {
        return true;
      }
      return false;
    },
    consume(inspected) {
      if (!inspected || inspected.ok !== true) {
        throw new Error("Cannot consume an invalid subscription mandate");
      }
      if (this.has(inspected)) {
        throw new Error("Subscription mandate replay refused: mandate was already approved/consumed.");
      }
      recordBounded(consumedDigests, digestOrder, inspected.mandateDigest);
      if (typeof inspected.mandateId === "string" && inspected.mandateId.length > 0) {
        recordBounded(consumedIds, idOrder, inspected.mandateId);
      }
    },
    authorize(input, options = {}) {
      const res = inspectSubscriptionMandate(input, { ...options, consumedMandates: this });
      if (!res.ok) return res;
      this.consume(res);
      return res;
    },
    size() {
      return consumedDigests.size;
    },
  };
}

export function inspectSubscriptionMandate(input, options = {}) {
  try {
    const activeNetwork = normalizeNetwork(options.activeNetwork ?? "signet");
    const { obj, fromDraftUri, rawUri } = parseSubscriptionInput(input);

    // Zero-tollman invariant: protocolFeeBps MUST be strictly 0
    const rawFee =
      obj.protocolFeeBps !== undefined ? obj.protocolFeeBps : obj.protocol_fee_bps;
    if (typeof rawFee !== "number" || !Number.isInteger(rawFee) || rawFee !== 0) {
      throw new Error(
        `Zero-tollman violation: subscription protocolFeeBps must be 0 (got ${String(rawFee)})`
      );
    }

    // Optional mandateId guard (used for replay detection alongside mandateDigest)
    const rawMandateId = obj.mandateId ?? obj.mandate_id ?? null;
    let mandateId = null;
    if (rawMandateId !== null && rawMandateId !== undefined && rawMandateId !== "") {
      if (typeof rawMandateId !== "string" || rawMandateId.length > 128) {
        throw new Error("mandateId must be a string up to 128 characters");
      }
      assertNoControlChars(rawMandateId, "mandateId");
      mandateId = rawMandateId;
    }

    // Network match guard
    const netRaw = obj.network ?? obj.net;
    if (!netRaw) {
      throw new Error("Subscription mandate missing required 'network'");
    }
    const network = normalizeNetwork(netRaw);
    if (network !== activeNetwork) {
      throw new Error(
        `Network mismatch: subscription targets '${network}' but active wallet network is '${activeNetwork}'`
      );
    }

    // Merchant address / pubkey guards
    const merchantAddress = obj.merchantAddress ?? obj.merchant_address ?? obj.recipient ?? null;
    if (merchantAddress !== null && merchantAddress !== undefined) {
      const inferred = inferAddressNetwork(String(merchantAddress));
      if (!isNetworkCompatible(inferred, network)) {
        throw new Error(
          `Merchant address network (${inferred}) mismatches subscription network (${network})`
        );
      }
    }

    const merchantPubkeyRaw = obj.merchantPubkey ?? obj.merchant_pubkey ?? obj.pk ?? null;
    const merchantPubkey = merchantPubkeyRaw
      ? validateCompressedPubkeyHex(String(merchantPubkeyRaw), "merchantPubkey")
      : null;

    const asset = String(obj.asset ?? "MSC").trim();
    if (!asset || asset.length > 32 || !/^[A-Za-z0-9._:-]+$/.test(asset)) {
      throw new Error("Invalid subscription asset identifier");
    }
    assertNotExodusOrRetired(asset, "asset");

    const merchantLabel = String(obj.merchantLabel ?? obj.merchant_label ?? "").trim();
    if (merchantLabel.length > MAX_TEXT_FIELD_LEN) {
      throw new Error("merchantLabel exceeds 256 characters");
    }
    if (merchantLabel) assertNoControlChars(merchantLabel, "merchantLabel");

    // Exact BigInt per-cycle & lifetime spend caps
    const perCycleRaw =
      obj.perCycleCapAtomic ??
      obj.per_cycle_cap_atomic ??
      obj.maxPerCycleAtomic ??
      obj.max_per_cycle_atomic;
    if (perCycleRaw === undefined) {
      throw new Error("Subscription mandate missing 'perCycleCapAtomic'");
    }
    const perCycleCapAtomic = parseExactAtomicInt(perCycleRaw, "perCycleCapAtomic");

    const lifetimeRaw =
      obj.lifetimeCapAtomic ??
      obj.lifetime_cap_atomic ??
      obj.maxLifetimeAtomic ??
      obj.max_lifetime_atomic;
    if (lifetimeRaw === undefined) {
      throw new Error("Subscription mandate missing 'lifetimeCapAtomic'");
    }
    const lifetimeCapAtomic = parseExactAtomicInt(lifetimeRaw, "lifetimeCapAtomic");

    if (lifetimeCapAtomic < perCycleCapAtomic) {
      throw new Error("lifetimeCapAtomic cannot be less than perCycleCapAtomic");
    }

    const maxRenewalsRaw =
      obj.maxRenewals ?? obj.max_renewals ?? obj.maxCycles ?? obj.max_cycles;
    if (maxRenewalsRaw === undefined) {
      throw new Error("Subscription mandate missing 'maxRenewals'");
    }
    const maxRenewalsBig = parseExactAtomicInt(maxRenewalsRaw, "maxRenewals");
    if (maxRenewalsBig > BigInt(MAX_SUBSCRIPTION_RENEWALS)) {
      throw new Error(`maxRenewals exceeds maximum of ${MAX_SUBSCRIPTION_RENEWALS}`);
    }
    const maxRenewals = Number(maxRenewalsBig);

    let periodSeconds = null;
    const periodRaw = obj.periodSeconds ?? obj.period_seconds;
    if (periodRaw !== undefined && periodRaw !== null && periodRaw !== "") {
      const pBig = parseExactAtomicInt(periodRaw, "periodSeconds");
      if (
        pBig < BigInt(MIN_SUBSCRIPTION_PERIOD_SECONDS) ||
        pBig > BigInt(MAX_SUBSCRIPTION_PERIOD_SECONDS)
      ) {
        throw new Error(
          `periodSeconds must be between ${MIN_SUBSCRIPTION_PERIOD_SECONDS} and ${MAX_SUBSCRIPTION_PERIOD_SECONDS}`
        );
      }
      periodSeconds = Number(pBig);
    }

    // Worst-case total spend calculation in exact BigInt (never overflows float)
    const uncappedTotalAtomic = perCycleCapAtomic * maxRenewalsBig;
    const worstCaseSpendAtomic =
      uncappedTotalAtomic < lifetimeCapAtomic ? uncappedTotalAtomic : lifetimeCapAtomic;
    const bindingConstraint =
      uncappedTotalAtomic <= lifetimeCapAtomic ? "max_renewals" : "lifetime_cap";

    let trustClass = TRUST_UNVERIFIED_DRAFT;
    let trustLabel = TRUST_LABEL_DRAFT;
    let isSigned = false;
    const warnings = [];

    if (!fromDraftUri && obj.sig && merchantPubkey) {
      validateDerSigHex(String(obj.sig));
      if (rawUri && obj.cs) {
        const csSuffix = `&cs=${obj.cs}`;
        if (!rawUri.endsWith(csSuffix)) {
          throw new Error("Checksum parameter 'cs' must be final");
        }
        const expectedCs = computeCommerceLinkChecksum(
          rawUri.slice(0, rawUri.length - csSuffix.length)
        );
        if (!ctEqualStrings(String(obj.cs), expectedCs)) {
          throw new Error("Subscription URI checksum mismatch");
        }
      }
      trustClass = TRUST_SIGNED_LINK;
      trustLabel = TRUST_LABEL_SIGNED;
      isSigned = true;
    } else {
      warnings.push(
        "Unverified Merchant Draft: unsigned subscription mandate. Confirm spend caps and merchant identity before authorizing."
      );
    }

    const summary = {
      ok: true,
      kind: "subscription_mandate",
      trustClass,
      trustLabel,
      isSigned,
      mandateId,
      network,
      asset,
      merchantLabel: merchantLabel || null,
      merchantAddress: merchantAddress ? String(merchantAddress) : null,
      merchantPubkey,
      protocolFeeBps: 0,
      perCycleCapAtomic: perCycleCapAtomic.toString(),
      perCycleCapFormatted: formatAtomicAmount(perCycleCapAtomic),
      lifetimeCapAtomic: lifetimeCapAtomic.toString(),
      lifetimeCapFormatted: formatAtomicAmount(lifetimeCapAtomic),
      maxRenewals,
      periodSeconds,
      uncappedTotalAtomic: uncappedTotalAtomic.toString(),
      uncappedTotalFormatted: formatAtomicAmount(uncappedTotalAtomic),
      worstCaseSpendAtomic: worstCaseSpendAtomic.toString(),
      worstCaseSpendFormatted: formatAtomicAmount(worstCaseSpendAtomic),
      bindingConstraint,
      warnings,
    };
    const mandateDigest = computeSubscriptionMandateDigest(summary);
    if (isConsumedByOption(options.consumedMandates, mandateDigest, mandateId)) {
      return {
        ok: false,
        error: "Subscription mandate replay refused: mandate was already approved/consumed.",
      };
    }
    return {
      ...summary,
      mandateDigest,
    };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

// ---------------------------------------------------------------------------
// 3. Offline Selective-Disclosure Receipt Verifier (RFC 9162 §2.1 Merkle)
// ---------------------------------------------------------------------------

/**
 * RFC 9162 §2.1 largest power of two strictly less than count.
 */
export function receiptMerkleSplit(count) {
  if (!Number.isInteger(count) || count <= 1) return 0;
  let k = 1;
  while (k * 2 < count) {
    k *= 2;
  }
  return k;
}

/**
 * RFC 9162 §2.1 leaf hash: SHA256(0x00 || payloadBytes).
 */
export function rfc9162LeafHash(payload) {
  const data = payload instanceof Uint8Array ? payload : utf8Encoder.encode(String(payload));
  const preimage = new Uint8Array(1 + data.length);
  preimage[0] = 0x00;
  preimage.set(data, 1);
  return sha256(preimage);
}

/**
 * Mastercoin receipt_merkle.rs canonical leaf hash:
 * SHA256(0x00 || "msc-chain-hash-v1\n" || canonical_64_lower_hex).
 */
export function rfc9162ChainLeafHash(chainHashHex) {
  hexToBytes(chainHashHex, { expectedBytes: 32, strictLower: true });
  return rfc9162LeafHash(LEAF_CHAIN_HASH_LABEL + chainHashHex);
}

/**
 * RFC 9162 §2.1 internal node hash: SHA256(0x01 || left[32] || right[32]).
 */
export function rfc9162NodeHash(leftBytes, rightBytes) {
  if (!(leftBytes instanceof Uint8Array) || leftBytes.length !== 32) {
    throw new Error("Left child hash must be 32 bytes");
  }
  if (!(rightBytes instanceof Uint8Array) || rightBytes.length !== 32) {
    throw new Error("Right child hash must be 32 bytes");
  }
  const preimage = new Uint8Array(65);
  preimage[0] = 0x01;
  preimage.set(leftBytes, 1);
  preimage.set(rightBytes, 33);
  return sha256(preimage);
}

function mthSlice(leaves) {
  const n = leaves.length;
  if (n === 1) return leaves[0];
  const k = receiptMerkleSplit(n);
  return rfc9162NodeHash(mthSlice(leaves.slice(0, k)), mthSlice(leaves.slice(k)));
}

function buildPathSlice(index, leaves, out) {
  const n = leaves.length;
  if (n <= 1) return;
  const k = receiptMerkleSplit(n);
  if (index < k) {
    buildPathSlice(index, leaves.slice(0, k), out);
    out.push(mthSlice(leaves.slice(k)));
  } else {
    buildPathSlice(index - k, leaves.slice(k), out);
    out.push(mthSlice(leaves.slice(0, k)));
  }
}

export function computeRfc9162MerkleRoot(leafHashes) {
  if (!Array.isArray(leafHashes) || leafHashes.length === 0 || leafHashes.length > MAX_WITNESS_PREFIX_ENTRIES) {
    throw new Error(`Invalid Merkle tree size (must be 1..=${MAX_WITNESS_PREFIX_ENTRIES})`);
  }
  const normalized = leafHashes.map((h) =>
    h instanceof Uint8Array ? h : hexToBytes(h, { expectedBytes: 32, strictLower: true })
  );
  return mthSlice(normalized);
}

export function buildRfc9162InclusionPath(leafHashes, index) {
  if (!Array.isArray(leafHashes) || leafHashes.length === 0 || leafHashes.length > MAX_WITNESS_PREFIX_ENTRIES) {
    throw new Error(`Invalid Merkle tree size (must be 1..=${MAX_WITNESS_PREFIX_ENTRIES})`);
  }
  if (!Number.isInteger(index) || index < 0 || index >= leafHashes.length) {
    throw new Error(`Leaf index ${index} out of bounds for tree size ${leafHashes.length}`);
  }
  const normalized = leafHashes.map((h) =>
    h instanceof Uint8Array ? h : hexToBytes(h, { expectedBytes: 32, strictLower: true })
  );
  const out = [];
  buildPathSlice(index, normalized, out);
  return out.map(bytesToHex);
}

export function verifyRfc9162InclusionProof({
  leafHash,
  leafIndex,
  treeSize,
  auditPath,
  expectedRoot,
}) {
  if (!Number.isInteger(treeSize) || treeSize < 1 || treeSize > MAX_WITNESS_PREFIX_ENTRIES) {
    throw new Error(`Invalid Merkle tree size ${treeSize} (must be 1..=${MAX_WITNESS_PREFIX_ENTRIES})`);
  }
  if (!Number.isInteger(leafIndex) || leafIndex < 0 || leafIndex >= treeSize) {
    throw new Error(`Leaf index ${leafIndex} out of bounds for tree size ${treeSize}`);
  }
  if (!Array.isArray(auditPath)) {
    throw new Error("auditPath must be an array of 64-char lowercase hex hashes");
  }
  const expectedRootBytes =
    expectedRoot instanceof Uint8Array
      ? expectedRoot
      : hexToBytes(expectedRoot, { expectedBytes: 32, strictLower: true });
  const expectedRootHex = bytesToHex(expectedRootBytes);

  let acc =
    leafHash instanceof Uint8Array
      ? leafHash
      : hexToBytes(leafHash, { expectedBytes: 32, strictLower: true });
  if (acc.length !== 32) {
    throw new Error("Leaf hash must be 32 bytes");
  }
  const leafHashHex = bytesToHex(acc);

  // Record exact top-down split directions for (leafIndex, treeSize).
  const isRightChild = [];
  let curIdx = leafIndex;
  let curCnt = treeSize;
  while (curCnt > 1) {
    const k = receiptMerkleSplit(curCnt);
    if (curIdx < k) {
      isRightChild.push(false);
      curCnt = k;
    } else {
      isRightChild.push(true);
      curIdx -= k;
      curCnt -= k;
    }
  }

  if (auditPath.length !== isRightChild.length) {
    throw new Error(
      `Invalid RFC 9162 inclusion path length: expected ${isRightChild.length}, got ${auditPath.length}`
    );
  }

  for (let step = 0; step < auditPath.length; step += 1) {
    const sib = hexToBytes(auditPath[step], { expectedBytes: 32, strictLower: true });
    const rightChild = isRightChild[isRightChild.length - 1 - step];
    acc = rightChild ? rfc9162NodeHash(sib, acc) : rfc9162NodeHash(acc, sib);
  }

  const computedRootHex = bytesToHex(acc);
  const valid = ctEqualStrings(computedRootHex, expectedRootHex);
  return {
    valid,
    leafHashHex,
    computedRootHex,
    expectedRootHex,
    pathLength: auditPath.length,
  };
}

export function verifySelectiveReceipt(input) {
  try {
    let obj;
    if (typeof input === "string") {
      if (input.trim().length === 0) {
        throw new Error("Receipt JSON must not be empty");
      }
      try {
        obj = JSON.parse(input);
      } catch (_) {
        throw new Error("Malformed selective-disclosure receipt JSON");
      }
    } else if (typeof input === "object" && input !== null && !Array.isArray(input)) {
      obj = input;
    } else {
      throw new Error("Receipt must be a JSON string or object");
    }

    if (typeof obj !== "object" || obj === null || Array.isArray(obj)) {
      throw new Error("Receipt JSON must be an object");
    }

    // Zero-tollman check if protocolFeeBps is present
    const protoFee = obj.protocolFeeBps ?? obj.protocol_fee_bps;
    if (protoFee !== undefined && (typeof protoFee !== "number" || !Number.isInteger(protoFee) || protoFee !== 0)) {
      throw new Error(`Zero-tollman violation: receipt protocolFeeBps must be 0 (got ${String(protoFee)})`);
    }

    const receiptId = obj.receiptId ?? obj.receipt_id ?? null;
    if (receiptId !== null) {
      assertNoControlChars(String(receiptId), "receiptId");
      if (String(receiptId).length > MAX_TEXT_FIELD_LEN) {
        throw new Error("receiptId exceeds 256 characters");
      }
    }

    const asset = String(obj.asset ?? "MSC").trim();
    if (!asset || asset.length > 32 || !/^[A-Za-z0-9._:-]+$/.test(asset)) {
      throw new Error("Invalid receipt asset identifier");
    }

    // Exact BigInt total & split conservation
    const totalRaw = obj.totalAtomic ?? obj.total_atomic;
    if (totalRaw === undefined) {
      throw new Error("Receipt missing 'totalAtomic'");
    }
    const totalAtomic = parseExactAtomicInt(totalRaw, "totalAtomic");

    const rawSplits = obj.splits;
    if (!Array.isArray(rawSplits) || rawSplits.length === 0 || rawSplits.length > MAX_RECEIPT_SPLITS) {
      throw new Error(`Receipt 'splits' must be a non-empty array (1..=${MAX_RECEIPT_SPLITS})`);
    }

    let splitSum = 0n;
    const normalizedSplits = [];
    for (let i = 0; i < rawSplits.length; i += 1) {
      const s = rawSplits[i];
      if (typeof s !== "object" || s === null) {
        throw new Error(`Split #${i} must be an object`);
      }
      const amtRaw = s.amountAtomic ?? s.amount_atomic;
      if (amtRaw === undefined) {
        throw new Error(`Split #${i} missing 'amountAtomic'`);
      }
      const amt = parseExactAtomicInt(amtRaw, `splits[${i}].amountAtomic`, { allowZero: true });
      splitSum += amt;
      if (splitSum > MAX_I64) {
        throw new Error("Receipt split sum exceeds i64::MAX atomic units");
      }
      const label = s.label !== undefined ? String(s.label).trim() : `split-${i + 1}`;
      assertNoControlChars(label, `splits[${i}].label`);
      const recipient = s.recipient !== undefined && s.recipient !== null ? String(s.recipient).trim() : null;
      if (recipient) {
        assertNotExodusOrRetired(recipient, `splits[${i}].recipient`);
      }
      normalizedSplits.push({
        label,
        recipient,
        amountAtomic: amt.toString(),
        amountFormatted: formatAtomicAmount(amt),
      });
    }

    if (splitSum !== totalAtomic) {
      throw new Error(
        `Exact BigInt split conservation failed: sum(${splitSum.toString()}) != totalAtomic(${totalAtomic.toString()})`
      );
    }

    // RFC 9162 Merkle inclusion proof
    const m = obj.merkle && typeof obj.merkle === "object" ? obj.merkle : obj;
    const leafIndex = m.leafIndex ?? m.leaf_index ?? m.index;
    const treeSize = m.treeSize ?? m.tree_size ?? m.entryCount ?? m.entry_count;
    const auditPath = m.auditPath ?? m.audit_path ?? m.inclusionPath ?? m.inclusion_path ?? m.path;
    const expectedRoot = m.merkleRoot ?? m.merkle_root ?? m.root;

    if (expectedRoot === undefined) {
      throw new Error("Receipt missing Merkle 'merkleRoot'");
    }

    let leafHashBytes;
    if (m.chainHash !== undefined || m.chain_hash !== undefined) {
      leafHashBytes = rfc9162ChainLeafHash(String(m.chainHash ?? m.chain_hash));
    } else if (m.leafPayload !== undefined || m.leaf_payload !== undefined) {
      const payload = m.leafPayload ?? m.leaf_payload;
      if (typeof payload !== "string" || payload.length === 0) {
        throw new Error("Receipt 'leafPayload' must be a non-empty string");
      }
      leafHashBytes = rfc9162LeafHash(payload);
    } else if (m.leafHash !== undefined || m.leaf_hash !== undefined) {
      leafHashBytes = hexToBytes(String(m.leafHash ?? m.leaf_hash), {
        expectedBytes: 32,
        strictLower: true,
      });
    } else {
      throw new Error("Receipt Merkle proof requires 'chainHash', 'leafPayload', or 'leafHash'");
    }

    const proof = verifyRfc9162InclusionProof({
      leafHash: leafHashBytes,
      leafIndex,
      treeSize,
      auditPath,
      expectedRoot,
    });

    if (!proof.valid) {
      throw new Error(
        `RFC 9162 Merkle inclusion proof mismatch: computed ${proof.computedRootHex}, expected ${proof.expectedRootHex}`
      );
    }

    return {
      ok: true,
      kind: "selective_receipt",
      verifiedOffline: true,
      receiptId: receiptId !== null ? String(receiptId) : null,
      asset,
      protocolFeeBps: 0,
      totalAtomic: totalAtomic.toString(),
      totalFormatted: formatAtomicAmount(totalAtomic),
      splitSumAtomic: splitSum.toString(),
      conservationValid: true,
      splits: normalizedSplits,
      merkle: {
        leafIndex,
        treeSize,
        pathLength: proof.pathLength,
        leafHashHex: proof.leafHashHex,
        merkleRootHex: proof.expectedRootHex,
        inclusionValid: true,
      },
    };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

// ---------------------------------------------------------------------------
// Unified Auto-Dispatch for the Commerce UI Panel
// ---------------------------------------------------------------------------

export function inspectCommerceInput(rawInput, options = {}) {
  if (typeof rawInput !== "string" || rawInput.trim().length === 0) {
    return {
      ok: false,
      error: "Paste a mastercoin:// URI, subscription mandate JSON, or selective-disclosure receipt JSON.",
    };
  }
  const trimmed = rawInput.trim();
  if (
    trimmed.startsWith("mastercoin://pay?") ||
    trimmed.startsWith("mastercoin://escrow?") ||
    trimmed.startsWith("mastercoin-draft://pay?") ||
    trimmed.startsWith("mastercoin-draft://escrow?")
  ) {
    return inspectCommerceUri(trimmed, options);
  }
  if (
    trimmed.startsWith("mastercoin://subscribe?") ||
    trimmed.startsWith("mastercoin-draft://subscribe?")
  ) {
    return inspectSubscriptionMandate(trimmed, options);
  }
  if (trimmed.startsWith("{")) {
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch (_) {
      return { ok: false, error: "Malformed JSON input" };
    }
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      if (
        parsed.kind === "selective_receipt" ||
        parsed.merkle !== undefined ||
        parsed.merkleRoot !== undefined ||
        parsed.merkle_root !== undefined ||
        parsed.splits !== undefined
      ) {
        return verifySelectiveReceipt(parsed);
      }
      if (
        parsed.kind === "subscription_mandate" ||
        parsed.perCycleCapAtomic !== undefined ||
        parsed.per_cycle_cap_atomic !== undefined ||
        parsed.lifetimeCapAtomic !== undefined ||
        parsed.lifetime_cap_atomic !== undefined ||
        parsed.maxRenewals !== undefined ||
        parsed.max_renewals !== undefined
      ) {
        return inspectSubscriptionMandate(parsed, options);
      }
    }
    return {
      ok: false,
      error: "Unrecognized JSON payload (expected a Subscription Mandate or Selective-Disclosure Receipt)",
    };
  }
  return inspectCommerceUri(trimmed, options);
}

// ---------------------------------------------------------------------------
// 5. Experimental Signet/Regtest Commerce -> Send Handoff Builder
// ---------------------------------------------------------------------------

export const SIGNET_ASSET_PROPERTY_MAP = Object.freeze({
  MSC: 1,
  TMSC: 2,
  USDT: 31,
  sUSDT: 31,
  SUSDT: 31,
});

const SIGNET_RETIRED_PREFIXES = Object.freeze([
  "mscp1",
  "tmscp1",
  "smscp1",
  "rmscp1",
  "mscq1",
  "mscpool1",
]);

const MAX_SAFE_BIG = BigInt(Number.MAX_SAFE_INTEGER);

/**
 * Convert an inspected commerce pay/draft URI into exact `wasm_signet_build_send`
 * parameters for manual 2-step review & local signing (never auto-signs or broadcasts).
 * Hard-refuses mainnet, escrow links, retired prefixes, Exodus addresses, witness Omni
 * recipients, cross-network mismatches, unknown assets, and unsafe integer overflows.
 */
export function buildSignetSendParamsFromCommerce(inspected, options = {}) {
  try {
    if (!inspected || inspected.ok !== true) {
      return { ok: false, error: "Inspect a valid commerce URI before loading into Signet Send." };
    }
    if (inspected.kind === "escrow") {
      return {
        ok: false,
        error: "Escrow links require a multi-party escrow funding transaction, not a direct simple send.",
      };
    }
    if (inspected.kind !== "pay" && inspected.kind !== "draft_pay") {
      return {
        ok: false,
        error: `Unsupported commerce kind '${String(inspected.kind)}' for direct Signet send.`,
      };
    }

    const net = String(inspected.network || "").trim().toLowerCase();
    if (net !== "signet" && net !== "regtest") {
      return {
        ok: false,
        error: "Live Signet signing refuses mainnet: experimental Signet/regtest only, no real funds.",
      };
    }

    const rawRecipient =
      inspected.recipient && String(inspected.recipient).trim().length > 0
        ? String(inspected.recipient).trim()
        : options.recipientOverride
          ? String(options.recipientOverride).trim()
          : "";
    if (!rawRecipient) {
      return {
        ok: false,
        error: "Commerce link has no recipient address. Provide a Signet/regtest recipient address first.",
      };
    }
    assertNoControlChars(rawRecipient, "recipient address");
    const lowerRecip = rawRecipient.toLowerCase();

    if (
      rawRecipient === MAINNET_EXODUS_ADDRESS ||
      rawRecipient === TESTNET_EXODUS_ADDRESS ||
      lowerRecip === MAINNET_EXODUS_ADDRESS.toLowerCase() ||
      lowerRecip === TESTNET_EXODUS_ADDRESS.toLowerCase()
    ) {
      return {
        ok: false,
        error: `Exodus address (${rawRecipient}) is forbidden as a payment recipient.`,
      };
    }
    for (const prefix of SIGNET_RETIRED_PREFIXES) {
      if (lowerRecip.startsWith(prefix)) {
        return {
          ok: false,
          error: `Retired address prefix '${prefix}' is rejected fail-closed.`,
        };
      }
    }
    if (
      rawRecipient.startsWith("1") ||
      rawRecipient.startsWith("3") ||
      lowerRecip.startsWith("bc1") ||
      lowerRecip.startsWith("msc1")
    ) {
      return {
        ok: false,
        error: "Mainnet recipient address refused: experimental Signet/regtest only, no real funds.",
      };
    }
    if (net === "signet" && (lowerRecip.startsWith("bcrt1") || lowerRecip.startsWith("rmsc1"))) {
      return {
        ok: false,
        error: "Regtest recipient address (bcrt1/rmsc1) does not match Signet network.",
      };
    }
    if (net === "regtest" && (lowerRecip.startsWith("tb1") || lowerRecip.startsWith("smsc1"))) {
      return {
        ok: false,
        error: "Signet recipient address (tb1/smsc1) does not match regtest network.",
      };
    }
    if (
      lowerRecip.startsWith("smsc1") ||
      lowerRecip.startsWith("tmsc1") ||
      lowerRecip.startsWith("rmsc1")
    ) {
      return {
        ok: false,
        error: "Shielded unified addresses require the shielded wallet flow, not Signet L1 simple send.",
      };
    }

    const rawAmt = String(inspected.amountAtomic ?? "").trim();
    if (!/^\d+$/.test(rawAmt)) {
      return { ok: false, error: "Commerce amount must be a positive integer in atomic units." };
    }
    const amt = BigInt(rawAmt);
    if (amt < 1n || amt > MAX_SAFE_BIG) {
      return {
        ok: false,
        error: `Commerce amount ${rawAmt} exceeds safe integer range (1..=${Number.MAX_SAFE_INTEGER}); refused to avoid precision loss.`,
      };
    }

    const asset = String(inspected.asset || "").trim();
    const assetUpper = asset.toUpperCase();
    const isBtc = assetUpper === "BTC" || assetUpper === "TBTC" || assetUpper === "SBTC";
    const isDraft = !inspected.isSigned;
    const trustLabel =
      inspected.trustLabel || (isDraft ? TRUST_LABEL_DRAFT : TRUST_LABEL_SIGNED);

    if (isBtc) {
      const sendParams = {
        network: net,
        kind: "btc",
        to: rawRecipient,
        amount_sats: Number(amt),
      };
      return {
        ok: true,
        sendParams,
        isDraft,
        trustLabel,
        summary: `${trustLabel}: ${formatAtomicAmount(amt)} ${asset || "BTC"} (${amt} sats) -> ${rawRecipient} (${net})`,
      };
    }

    // Omni Simple Send path: resolve property ID and enforce legacy P2PKH/P2SH Class C safety.
    let propertyId = null;
    if (options.propertyId !== undefined && options.propertyId !== null && options.propertyId !== "") {
      const candidate = Number(options.propertyId);
      if (!Number.isSafeInteger(candidate) || candidate < 1) {
        return { ok: false, error: "Override propertyId must be a positive safe integer." };
      }
      propertyId = candidate;
    } else if (Object.hasOwn(SIGNET_ASSET_PROPERTY_MAP, asset)) {
      propertyId = SIGNET_ASSET_PROPERTY_MAP[asset];
    } else if (Object.hasOwn(SIGNET_ASSET_PROPERTY_MAP, assetUpper)) {
      propertyId = SIGNET_ASSET_PROPERTY_MAP[assetUpper];
    }
    if (!propertyId) {
      return {
        ok: false,
        error: `Unknown Omni asset '${asset}' for Signet send (no mapped property ID).`,
      };
    }

    if (lowerRecip.startsWith("tb1") || lowerRecip.startsWith("bcrt1")) {
      return {
        ok: false,
        error:
          "Omni Simple Send refuses witness recipient addresses (tb1/bcrt1): legacy P2PKH/P2SH (m/n/2) required for omnicored Class C reference safety.",
      };
    }
    const firstCh = rawRecipient[0];
    if (firstCh !== "m" && firstCh !== "n" && firstCh !== "2") {
      return {
        ok: false,
        error:
          "Omni Simple Send requires a Signet/regtest legacy P2PKH/P2SH recipient address (m/n/2).",
      };
    }

    const sendParams = {
      network: net,
      kind: "omni-simple-send",
      to: rawRecipient,
      property_id: propertyId,
      amount: Number(amt),
    };
    return {
      ok: true,
      sendParams,
      isDraft,
      trustLabel,
      summary: `${trustLabel}: ${formatAtomicAmount(amt)} ${asset} (property #${propertyId}, ${amt} atomic) -> ${rawRecipient} (${net})`,
    };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

