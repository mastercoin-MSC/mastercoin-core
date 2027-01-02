/**
 * Universal Zero-Dependency Wallet-Commerce Bridge for Mastercoin.
 *
 * Pure ESM JavaScript (Node.js 22+ and modern browsers), zero external npm/CDN
 * dependencies, zero DOM/HTML-sink usage, zero secret or private-key handling.
 *
 * Connects merchant web apps (POS, Subscriptions, Classifieds, Property MLS,
 * Shopify/WooCommerce storefronts) to all 4 Mastercoin wallet surfaces:
 *   1. Browser Extension (`window.mastercoin`)
 *   2. Web PWA (`https://wallet.mastercoin.org` deep-link fallback)
 *   3. Desktop Loopback Bridge (`mastercoin-desktop`, strictly `127.0.0.1` only)
 *   4. Mobile Universal Link Handoff (`mastercoin-mobile`)
 *
 * Protocol parity:
 *   - Commerce URIs: `rust/crates/mastercoin-escrow/src/commerce_link.rs`,
 *     `web/mastercoin-classifieds/classifieds_engine.mjs`, and
 *     `contrib/mastercoin/merchant-bridge/merchant_bridge.py` (`mastercoin-draft://pay?`).
 *   - Subscriptions: `rust/crates/mastercoin-escrow/src/subscriptions.rs`
 *     (`protocolFeeBps === 0`, exact BigInt caps, `60..=31_536_000` s intervals).
 *   - Receipts: RFC 9162 SHA-256 (`0x00`/`0x01`) Merkle inclusion proofs with
 *     exact `web/mastercoin-property-mls/property_mls_engine.mjs` parity.
 */

// ============================================================================
// Protocol Constants & Bounds
// ============================================================================

export const MAINNET_EXODUS_ADDRESS = "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P";
export const TESTNET_EXODUS_ADDRESS = "mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv";
export const DEFAULT_DRAFT_PK = "00".repeat(33);

/**
 * Retired legacy shielded prefixes and internal pool prototype prefixes
 * unconditionally refused fail-closed (`mastercoin-stark/src/address.rs`).
 */
export const RETIRED_ADDRESS_PREFIXES = Object.freeze([
  "mscp1",
  "smscp1",
  "tmscp1",
  "rmscp1",
  "mscq1",
  "mscpool1",
  "smscpool1",
  "tmscpool1",
  "rmscpool1",
]);

export const SUPPORTED_NETWORKS = Object.freeze(["mainnet", "signet", "regtest"]);

export const COMMERCE_URI_CS_DOMAIN = "Mastercoin:CommerceLinkCS:v1\0";
export const RFC9162_CHAIN_LEAF_LABEL = "\x00msc-chain-hash-v1\n";

export const MAX_URI_LEN = 2048;
export const MIN_ATOMIC = 1n;
export const MAX_ATOMIC = 9223372036854775807n; // i64::MAX
export const MAX_EXPIRY_UNIX = 4102444800n;
export const ESCROW_TIMEOUT_MIN_BLOCKS = 6;
export const ESCROW_TIMEOUT_MAX_BLOCKS = 100800;
export const ESCROW_FEE_MAX_BPS = 1000;

export const SUBSCRIPTION_MANDATE_VERSION = 1;
export const MIN_SUBSCRIPTION_PERIOD_SECONDS = 60;
export const MAX_SUBSCRIPTION_PERIOD_SECONDS = 31_536_000; // 365 days
export const MAX_SUBSCRIPTION_LABEL_LEN = 80;

export const MAX_DUCTOR_WITNESS_WINDOW = 50_000;

export const DEFAULT_PWA_BASE_URL = "https://wallet.mastercoin.org";
export const DEFAULT_MOBILE_UNIVERSAL_BASE_URL = "https://wallet.mastercoin.org/app";

const SECP256K1_N =
  0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const SECP256K1_HALF_N = SECP256K1_N >> 1n;

const COMMERCE_PARAM_RANK = Object.freeze({
  pk: 0,
  asset: 1,
  amt: 2,
  net: 3,
  rails: 4,
  exp: 5,
  onion: 6,
  memo: 7,
  arb: 8,
  to: 9,
  fee: 10,
  sig: 11,
  cs: 12,
});

const DRAFT_PARAM_RANK = Object.freeze({
  pk: 0,
  asset: 1,
  amt: 2,
  net: 3,
  rails: 4,
  exp: 5,
  onion: 6,
  memo: 7,
  cs: 8,
});

// ============================================================================
// Pure-JS FIPS 180-4 SHA-256 & Constant-Time Helpers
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

const SHA256_IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

const TEXT_ENCODER = new TextEncoder();

export function utf8ToBytes(str) {
  if (typeof str !== "string") {
    throw new Error("utf8ToBytes requires a string");
  }
  return TEXT_ENCODER.encode(str);
}

export function concatBytes(...chunks) {
  let total = 0;
  for (const c of chunks) {
    if (!(c instanceof Uint8Array)) {
      throw new Error("concatBytes expects Uint8Array chunks");
    }
    total += c.length;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.length;
  }
  return out;
}

export function bytesToHex(bytes) {
  if (!(bytes instanceof Uint8Array)) {
    throw new Error("bytesToHex expects Uint8Array");
  }
  let s = "";
  for (let i = 0; i < bytes.length; i += 1) {
    s += bytes[i].toString(16).padStart(2, "0");
  }
  return s;
}

export function hexToBytes(hex, expectedBytes = null) {
  if (
    typeof hex !== "string" ||
    hex.length === 0 ||
    hex.length % 2 !== 0 ||
    !/^[0-9a-f]+$/.test(hex)
  ) {
    throw new Error("canonical lowercase hex required");
  }
  const byteLen = hex.length / 2;
  if (expectedBytes !== null && byteLen !== expectedBytes) {
    throw new Error(`expected ${expectedBytes} bytes, got ${byteLen}`);
  }
  const out = new Uint8Array(byteLen);
  for (let i = 0; i < byteLen; i += 1) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function ctEqBytes(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

function rotr32(x, n) {
  return ((x >>> n) | (x << (32 - n))) >>> 0;
}

export function sha256Bytes(input) {
  const bytes = input instanceof Uint8Array ? input : utf8ToBytes(input);
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  const dv = new DataView(padded.buffer);
  dv.setBigUint64(paddedLen - 8, BigInt(bytes.length) * 8n, false);

  let [h0, h1, h2, h3, h4, h5, h6, h7] = SHA256_IV;
  const w = new Uint32Array(64);

  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = dv.getUint32(off + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10);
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
    for (let i = 0; i < 64; i += 1) {
      const S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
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
  ov.setUint32(0, h0, false);
  ov.setUint32(4, h1, false);
  ov.setUint32(8, h2, false);
  ov.setUint32(12, h3, false);
  ov.setUint32(16, h4, false);
  ov.setUint32(20, h5, false);
  ov.setUint32(24, h6, false);
  ov.setUint32(28, h7, false);
  return out;
}

export function sha256Hex(input) {
  return bytesToHex(sha256Bytes(input));
}

// ============================================================================
// Shared Validation Primitives
// ============================================================================

function assertNoControlChars(str, fieldName) {
  if (typeof str !== "string") {
    throw new Error(`${fieldName} must be a string`);
  }
  for (let i = 0; i < str.length; i += 1) {
    const code = str.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      throw new Error(`${fieldName} contains forbidden control character`);
    }
  }
}

function isCanonicalDecimalStr(s) {
  return typeof s === "string" && /^(0|[1-9][0-9]*)$/.test(s);
}

function isCanonicalHash32Hex(hex) {
  return typeof hex === "string" && /^[0-9a-f]{64}$/.test(hex);
}

function isValidCompressedPubkeyHex(hex) {
  return typeof hex === "string" && /^(02|03)[0-9a-f]{64}$/.test(hex);
}

function isValidToken(s, maxLen = 32) {
  return typeof s === "string" && s.length > 0 && s.length <= maxLen && /^[A-Za-z0-9._:-]+$/.test(s);
}

function isValidV3OnionEndpoint(ep) {
  if (typeof ep !== "string") return false;
  const idx = ep.lastIndexOf(":");
  if (idx <= 0) return false;
  const host = ep.slice(0, idx);
  const portStr = ep.slice(idx + 1);
  if (!isCanonicalDecimalStr(portStr)) return false;
  const port = Number(portStr);
  if (!Number.isSafeInteger(port) || port < 1 || port > 65535) return false;
  if (!host.endsWith(".onion")) return false;
  const stem = host.slice(0, -6);
  return stem.length === 56 && /^[a-z2-7]{56}$/.test(stem);
}

function decodeBip66LowSDerHex(sigHex) {
  const der = hexToBytes(sigHex);
  if (der.length < 8 || der.length > 73 || der[0] !== 0x30 || der[1] !== der.length - 2) {
    throw new Error("invalid DER signature envelope");
  }
  let p = 2;
  const readInt = () => {
    if (p + 2 > der.length || der[p] !== 0x02) {
      throw new Error("invalid DER integer tag");
    }
    const len = der[p + 1];
    p += 2;
    if (len === 0 || p + len > der.length) {
      throw new Error("invalid DER integer length");
    }
    const slice = der.subarray(p, p + len);
    if ((slice[0] & 0x80) !== 0) {
      throw new Error("negative DER integer");
    }
    if (len > 1 && slice[0] === 0x00 && (slice[1] & 0x80) === 0) {
      throw new Error("non-canonical DER padding");
    }
    p += len;
    let v = 0n;
    for (let i = 0; i < slice.length; i += 1) {
      v = (v << 8n) | BigInt(slice[i]);
    }
    return v;
  };
  const r = readInt();
  const s = readInt();
  if (p !== der.length) {
    throw new Error("trailing bytes in DER signature");
  }
  if (r < 1n || r >= SECP256K1_N || s < 1n || s > SECP256K1_HALF_N) {
    throw new Error("DER signature outside BIP-66 low-S range");
  }
  return { r, s };
}

function normalizeNetwork(network, fieldName = "network") {
  if (typeof network !== "string" || !SUPPORTED_NETWORKS.includes(network)) {
    throw new Error(`${fieldName} must be one of ${SUPPORTED_NETWORKS.join(", ")}`);
  }
  return network;
}

/**
 * Checks whether a string begins with any retired shielded/pool prefix.
 */
export function hasRetiredAddressPrefix(value) {
  if (typeof value !== "string") return false;
  const lower = value.toLowerCase();
  return RETIRED_ADDRESS_PREFIXES.some((prefix) => lower.startsWith(prefix));
}

/**
 * Checks whether a value contains any retired prefix or Exodus address token.
 */
function assertNoRetiredPrefixOrExodusInText(text, fieldName) {
  if (text.includes(MAINNET_EXODUS_ADDRESS) || text.includes(TESTNET_EXODUS_ADDRESS)) {
    throw new Error(`${fieldName} references forbidden Omni ExodusAddress`);
  }
  const lower = text.toLowerCase();
  for (const prefix of RETIRED_ADDRESS_PREFIXES) {
    const re = new RegExp(`(?:^|[^a-z0-9])${prefix}[02-9ac-hj-np-z]{4,}`, "i");
    if (re.test(lower)) {
      throw new Error(`${fieldName} contains retired address prefix '${prefix}'`);
    }
  }
}

/**
 * Validate a Bitcoin / Mastercoin address fail-closed.
 * - Rejects control chars, whitespace, retired prefixes, and Exodus addresses.
 * - Enforces single-case Bech32/Bech32m and network compatibility.
 * - Optionally rejects native witness on mainnet (Omni Class C recipient rule).
 */
export function validateMastercoinAddress(
  address,
  { expectedNetwork = null, forbidMainnetWitness = false, fieldName = "address" } = {}
) {
  if (typeof address !== "string" || address.length === 0 || address.length > 128) {
    throw new Error(`${fieldName} must be a non-empty string`);
  }
  assertNoControlChars(address, fieldName);
  if (/\s/.test(address)) {
    throw new Error(`${fieldName} must not contain whitespace`);
  }
  if (address === MAINNET_EXODUS_ADDRESS || address === TESTNET_EXODUS_ADDRESS) {
    throw new Error(`${fieldName} must not be the Omni ExodusAddress`);
  }
  if (hasRetiredAddressPrefix(address)) {
    throw new Error(`${fieldName} uses a retired Mastercoin address prefix`);
  }

  const lower = address.toLowerCase();
  let inferredNetwork = null;
  let isWitness = false;
  let isShielded = false;

  const checkSingleCaseBech32 = () => {
    if (address !== lower && address !== address.toUpperCase()) {
      throw new Error(`${fieldName} has mixed-case Bech32/Bech32m encoding`);
    }
  };

  if (lower.startsWith("bc1q") || lower.startsWith("bc1p")) {
    checkSingleCaseBech32();
    if (address.length < 42 || address.length > 90) {
      throw new Error(`${fieldName} has invalid mainnet Bech32 length`);
    }
    inferredNetwork = "mainnet";
    isWitness = true;
  } else if (lower.startsWith("tb1q") || lower.startsWith("tb1p")) {
    checkSingleCaseBech32();
    if (address.length < 42 || address.length > 90) {
      throw new Error(`${fieldName} has invalid signet/testnet Bech32 length`);
    }
    inferredNetwork = "signet";
    isWitness = true;
  } else if (lower.startsWith("bcrt1q") || lower.startsWith("bcrt1p")) {
    checkSingleCaseBech32();
    if (address.length < 44 || address.length > 90) {
      throw new Error(`${fieldName} has invalid regtest Bech32 length`);
    }
    inferredNetwork = "regtest";
    isWitness = true;
  } else if (/^msc1[02-9ac-hj-np-z]{20,110}$/.test(lower)) {
    checkSingleCaseBech32();
    inferredNetwork = "mainnet";
    isShielded = true;
  } else if (/^smsc1[02-9ac-hj-np-z]{20,110}$/.test(lower)) {
    checkSingleCaseBech32();
    inferredNetwork = "signet";
    isShielded = true;
  } else if (/^rmsc1[02-9ac-hj-np-z]{20,110}$/.test(lower)) {
    checkSingleCaseBech32();
    inferredNetwork = "regtest";
    isShielded = true;
  } else if (/^[13][1-9A-HJ-NP-Za-km-z]{25,34}$/.test(address)) {
    inferredNetwork = "mainnet";
  } else if (/^[mn2][1-9A-HJ-NP-Za-km-z]{25,34}$/.test(address)) {
    inferredNetwork = "testnet_or_regtest";
  } else {
    throw new Error(`${fieldName} is not a supported Mastercoin/Bitcoin address`);
  }

  if (expectedNetwork !== null) {
    const exp = normalizeNetwork(expectedNetwork, "expectedNetwork");
    const compatible =
      (exp === "mainnet" && inferredNetwork === "mainnet") ||
      (exp === "signet" && (inferredNetwork === "signet" || inferredNetwork === "testnet_or_regtest")) ||
      (exp === "regtest" && (inferredNetwork === "regtest" || inferredNetwork === "testnet_or_regtest"));
    if (!compatible) {
      throw new Error(
        `${fieldName} network (${inferredNetwork}) mismatches expected network (${exp})`
      );
    }
  }

  if (forbidMainnetWitness && isWitness && (expectedNetwork === "mainnet" || inferredNetwork === "mainnet")) {
    throw new Error(
      `${fieldName} cannot be a mainnet native witness address for Omni Class C settlement`
    );
  }

  return { address, network: inferredNetwork, isWitness, isShielded };
}

/**
 * Strictly validates a `mastercoin-desktop` loopback bridge URL.
 * Fail-closed SSRF defense: ONLY literal `127.0.0.1` with an explicit port is
 * permitted (rejects `localhost`, `0.0.0.0`, `127.0.0.2`, `[::1]`, cloud
 * metadata IPs, private RFC1918 hosts, DNS names, credentials, and non-HTTP(S)).
 */
export function validateDesktopLoopbackUrl(rawUrl) {
  if (typeof rawUrl !== "string" || rawUrl.length === 0 || rawUrl.length > 256) {
    throw new Error("desktopBridgeUrl must be a non-empty string");
  }
  assertNoControlChars(rawUrl, "desktopBridgeUrl");
  if (/\s/.test(rawUrl)) {
    throw new Error("desktopBridgeUrl must not contain whitespace");
  }
  // Reject non-canonical IP encodings (hex/octal/decimal) before URL normalization.
  const hostMatch = rawUrl.match(/^https?:\/\/([^/?#]+)/i);
  if (!hostMatch) {
    throw new Error("desktopBridgeUrl must use http:// or https:// scheme");
  }
  const rawAuthority = hostMatch[1];
  if (rawAuthority.includes("@")) {
    throw new Error("desktopBridgeUrl must not embed credentials (SSRF/userinfo rejected)");
  }
  if (!/^127\.0\.0\.1:[1-9][0-9]{0,4}$/.test(rawAuthority)) {
    throw new Error(
      `desktopBridgeUrl rejected (SSRF protection): only literal 127.0.0.1:<port> loopback is allowed`
    );
  }

  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error("desktopBridgeUrl is not a valid URL");
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("desktopBridgeUrl protocol must be http: or https:");
  }
  if (parsed.hostname !== "127.0.0.1") {
    throw new Error("desktopBridgeUrl rejected (SSRF protection): hostname must be 127.0.0.1");
  }
  if (parsed.username || parsed.password) {
    throw new Error("desktopBridgeUrl must not contain credentials");
  }
  const port = Number(parsed.port);
  if (!Number.isSafeInteger(port) || port < 1 || port > 65535) {
    throw new Error("desktopBridgeUrl port must be in 1..=65535");
  }
  if (parsed.search || parsed.hash) {
    throw new Error("desktopBridgeUrl must not contain query or fragment components");
  }
  return `${parsed.protocol}//127.0.0.1:${port}`;
}

/**
 * Validates an HTTPS base URL for PWA / Mobile universal link handoff.
 */
export function validateHttpsBaseUrl(rawUrl, fieldName = "fallbackBaseUrl") {
  if (typeof rawUrl !== "string" || rawUrl.length === 0 || rawUrl.length > 512) {
    throw new Error(`${fieldName} must be a non-empty string`);
  }
  assertNoControlChars(rawUrl, fieldName);
  if (/\s/.test(rawUrl)) {
    throw new Error(`${fieldName} must not contain whitespace`);
  }
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`${fieldName} is not a valid URL`);
  }
  if (parsed.protocol !== "https:") {
    throw new Error(`${fieldName} must use https://`);
  }
  if (parsed.username || parsed.password) {
    throw new Error(`${fieldName} must not embed credentials`);
  }
  if (parsed.search || parsed.hash) {
    throw new Error(`${fieldName} must not contain query or fragment`);
  }
  const cleanPath = parsed.pathname.replace(/\/+$/, "");
  return `${parsed.origin}${cleanPath}`;
}

// ============================================================================
// Commerce Link Checksum & Fail-Closed URI Pre-Validator
// ============================================================================

export function commerceLinkChecksum(payload) {
  return bytesToHex(
    sha256Bytes(concatBytes(utf8ToBytes(COMMERCE_URI_CS_DOMAIN), utf8ToBytes(payload))).subarray(0, 4)
  );
}

/**
 * Strict fail-closed validator for `mastercoin://pay?`, `mastercoin://escrow?`,
 * and `mastercoin-draft://pay?` commerce URIs.
 */
export function validateCommerceUri(
  uri,
  { expectedNetwork = null, recipient = null, requireSigned = false } = {}
) {
  if (typeof uri !== "string" || uri.length === 0 || uri.length > MAX_URI_LEN) {
    throw new Error(`commerce URI must be 1..=${MAX_URI_LEN} ASCII bytes`);
  }
  for (let i = 0; i < uri.length; i += 1) {
    const code = uri.charCodeAt(i);
    if (code <= 0x20 || code >= 0x7f) {
      throw new Error("commerce URI contains forbidden whitespace, control, or non-ASCII character");
    }
  }

  let kind;
  let prefix;
  let isDraft = false;
  if (uri.startsWith("mastercoin://pay?")) {
    kind = "pay";
    prefix = "mastercoin://pay?";
  } else if (uri.startsWith("mastercoin://escrow?")) {
    kind = "escrow";
    prefix = "mastercoin://escrow?";
  } else if (uri.startsWith("mastercoin-draft://pay?")) {
    kind = "pay";
    prefix = "mastercoin-draft://pay?";
    isDraft = true;
  } else {
    throw new Error(
      "unsupported commerce URI scheme (expected mastercoin://pay?, mastercoin://escrow?, or mastercoin-draft://pay?)"
    );
  }

  if (requireSigned && isDraft) {
    throw new Error("unsigned mastercoin-draft:// URI cannot be used where a signed checkout is required");
  }

  const query = uri.slice(prefix.length);
  if (!query || query.includes("?") || query.includes("#")) {
    throw new Error("commerce URI query must not be empty or contain '?' or '#'");
  }

  assertNoRetiredPrefixOrExodusInText(uri, "commerce URI");

  const csIdx = uri.lastIndexOf("&cs=");
  if (csIdx < 0) {
    throw new Error("commerce URI missing trailing '&cs=' checksum");
  }
  const csHex = uri.slice(csIdx + 4);
  if (!/^[0-9a-f]{8}$/.test(csHex)) {
    throw new Error("commerce URI checksum 'cs' must be 8 lowercase hex chars");
  }
  const expectedCs = commerceLinkChecksum(uri.slice(0, csIdx));
  if (!ctEqBytes(hexToBytes(csHex, 4), hexToBytes(expectedCs, 4))) {
    throw new Error("commerce URI checksum mismatch");
  }

  const rankTable = isDraft ? DRAFT_PARAM_RANK : COMMERCE_PARAM_RANK;
  const seen = new Set();
  const params = Object.create(null);
  let lastRank = -1;
  let lastKey = "";

  for (const pair of query.split("&")) {
    const eq = pair.indexOf("=");
    if (eq <= 0) {
      throw new Error("malformed query parameter in commerce URI");
    }
    const k = pair.slice(0, eq);
    const v = pair.slice(eq + 1);
    if (!v || v.includes("=")) {
      throw new Error(`malformed value in commerce URI param '${k}'`);
    }
    if (seen.has(k)) {
      throw new Error(`duplicate commerce URI param '${k}'`);
    }
    if (isDraft && k === "sig") {
      throw new Error("mastercoin-draft:// URI must not contain 'sig' (draft-spoofing-as-signed rejected)");
    }
    const rank = Object.prototype.hasOwnProperty.call(rankTable, k) ? rankTable[k] : undefined;
    if (rank === undefined) {
      throw new Error(`unknown or disallowed commerce URI param '${k}'`);
    }
    if (lastRank !== -1 && rank <= lastRank) {
      throw new Error("commerce URI params not in canonical order");
    }
    seen.add(k);
    lastRank = rank;
    lastKey = k;
    params[k] = v;
  }

  if (lastKey !== "cs") {
    throw new Error("commerce URI checksum param 'cs' must be last");
  }

  // Required base fields
  if (!params.pk) throw new Error("missing pk");
  if (isDraft) {
    if (params.pk !== DEFAULT_DRAFT_PK && !isValidCompressedPubkeyHex(params.pk)) {
      throw new Error("invalid draft pk (expected 33-byte compressed pubkey or 66-zero draft placeholder)");
    }
  } else {
    if (params.pk === DEFAULT_DRAFT_PK) {
      throw new Error("all-zero draft placeholder pk is forbidden on mastercoin:// URIs");
    }
    if (!isValidCompressedPubkeyHex(params.pk)) {
      throw new Error("invalid compressed secp256k1 pk");
    }
  }

  if (!params.asset || !isValidToken(params.asset, 32)) {
    throw new Error("invalid asset token");
  }
  if (!params.amt || !isCanonicalDecimalStr(params.amt)) {
    throw new Error("amt must be a canonical integer string");
  }
  const amountAtomic = BigInt(params.amt);
  if (amountAtomic < MIN_ATOMIC || amountAtomic > MAX_ATOMIC) {
    throw new Error(`amt out of Omni range ${MIN_ATOMIC}..=${MAX_ATOMIC}`);
  }

  const net = normalizeNetwork(params.net, "net");
  if (expectedNetwork !== null && expectedNetwork !== undefined) {
    const expNet = normalizeNetwork(expectedNetwork, "network");
    if (net !== expNet) {
      throw new Error(`cross-network mismatch: URI is '${net}' but expected '${expNet}'`);
    }
  }

  if (!params.rails) throw new Error("missing rails");
  const rails = params.rails.split(",");
  if (
    rails.length === 0 ||
    rails.length > 16 ||
    rails.some((r) => !isValidToken(r, 32)) ||
    new Set(rails).size !== rails.length
  ) {
    throw new Error("rails must be 1..=16 unique valid tokens");
  }

  if (!params.exp || !isCanonicalDecimalStr(params.exp)) {
    throw new Error("exp must be a canonical integer string");
  }
  const expiryUnix = BigInt(params.exp);
  if (expiryUnix < 1n || expiryUnix > MAX_EXPIRY_UNIX) {
    throw new Error(`exp out of range 1..=${MAX_EXPIRY_UNIX}`);
  }

  if (params.onion !== undefined && !isValidV3OnionEndpoint(params.onion)) {
    throw new Error("invalid v3 onion endpoint");
  }
  if (params.memo !== undefined && !isCanonicalHash32Hex(params.memo)) {
    throw new Error("memo must be 64 lowercase hex characters");
  }

  let escrow = null;
  if (kind === "escrow") {
    if (!params.arb || !params.to || !params.fee) {
      throw new Error("escrow URI missing required arb/to/fee params");
    }
    if (!isValidCompressedPubkeyHex(params.arb) || params.arb === params.pk) {
      throw new Error("escrow arb must be a valid compressed pubkey distinct from pk");
    }
    if (!isCanonicalDecimalStr(params.to)) {
      throw new Error("escrow timeout 'to' must be canonical integer");
    }
    const timeoutBlocks = Number(params.to);
    if (
      !Number.isSafeInteger(timeoutBlocks) ||
      timeoutBlocks < ESCROW_TIMEOUT_MIN_BLOCKS ||
      timeoutBlocks > ESCROW_TIMEOUT_MAX_BLOCKS
    ) {
      throw new Error(`escrow timeout 'to' out of ${ESCROW_TIMEOUT_MIN_BLOCKS}..=${ESCROW_TIMEOUT_MAX_BLOCKS}`);
    }
    if (!isCanonicalDecimalStr(params.fee)) {
      throw new Error("escrow 'fee' must be canonical integer");
    }
    const feeBps = Number(params.fee);
    if (!Number.isSafeInteger(feeBps) || feeBps < 0 || feeBps > ESCROW_FEE_MAX_BPS) {
      throw new Error(`escrow 'fee' out of 0..=${ESCROW_FEE_MAX_BPS}`);
    }
    escrow = { arbiterPubkey: params.arb, timeoutBlocks, feeBps };
  } else if (params.arb !== undefined || params.to !== undefined || params.fee !== undefined) {
    throw new Error("escrow params (arb/to/fee) are forbidden on pay URIs");
  }

  let signed = false;
  if (params.sig !== undefined) {
    decodeBip66LowSDerHex(params.sig);
    signed = true;
  }
  if (requireSigned && !signed) {
    throw new Error("signed commerce URI required (missing 'sig')");
  }

  let validatedRecipient = null;
  if (recipient !== null && recipient !== undefined) {
    validatedRecipient = validateMastercoinAddress(recipient, {
      expectedNetwork: net,
      forbidMainnetWitness: false,
      fieldName: "recipient",
    });
  }

  return Object.freeze({
    uri,
    kind,
    isDraft,
    signed,
    pk: params.pk,
    asset: params.asset,
    amountAtomic,
    network: net,
    rails: Object.freeze(rails),
    expiryUnix,
    onion: params.onion ?? null,
    memo: params.memo ?? null,
    escrow,
    sig: params.sig ?? null,
    checksum: csHex,
    recipient: validatedRecipient,
  });
}

// ============================================================================
// 1. Wallet Surface Detection Across All 4 Mastercoin Wallets
// ============================================================================

/**
 * Detects all 4 Mastercoin wallet surfaces in a browser, Node.js, or mocked
 * environment without mutating globals:
 *   - `extension`: `window.mastercoin` (`isMastercoin === true`)
 *   - `desktop`: `mastercoin-desktop` loopback bridge (strictly `127.0.0.1` only)
 *   - `mobile`: `mastercoin-mobile` universal link handoff
 *   - `pwa`: `https://wallet.mastercoin.org` PWA deep-link fallback
 */
export function detectMastercoinWallets(env = globalThis) {
  const ctx = env && typeof env === "object" ? env : {};
  const win = ctx.window && typeof ctx.window === "object" ? ctx.window : ctx;
  const nav = ctx.navigator && typeof ctx.navigator === "object"
    ? ctx.navigator
    : win.navigator && typeof win.navigator === "object"
      ? win.navigator
      : {};

  // 1) Browser Extension (`window.mastercoin`)
  const rawExt = win.mastercoin;
  const extensionAvailable = Boolean(
    rawExt &&
      typeof rawExt === "object" &&
      rawExt.isMastercoin === true &&
      (typeof rawExt.request === "function" ||
        typeof rawExt.requestFreebayCheckout === "function")
  );
  const extension = Object.freeze({
    id: "extension",
    label: "Mastercoin Browser Extension",
    available: extensionAvailable,
    transport: "window.mastercoin",
    version: extensionAvailable && typeof rawExt.version === "string" ? rawExt.version : null,
    provider: extensionAvailable ? rawExt : null,
    capabilities: Object.freeze({
      checkout: extensionAvailable && (typeof rawExt.requestFreebayCheckout === "function" || typeof rawExt.request === "function"),
      draftCheckout: extensionAvailable && (typeof rawExt.requestDraftCheckout === "function" || typeof rawExt.request === "function"),
      subscriptions: extensionAvailable && (typeof rawExt.requestSubscriptionMandate === "function" || typeof rawExt.request === "function"),
      receiptVerification: extensionAvailable && (typeof rawExt.verifyCommerceReceipt === "function" || typeof rawExt.request === "function"),
    }),
  });

  // 2) Desktop Loopback Bridge (`mastercoin-desktop`, strictly 127.0.0.1)
  let desktopEndpoint = null;
  if (ctx.desktopBridgeUrl !== undefined && ctx.desktopBridgeUrl !== null && ctx.desktopBridgeUrl !== "") {
    // Fail closed on any non-loopback SSRF URL.
    desktopEndpoint = validateDesktopLoopbackUrl(ctx.desktopBridgeUrl);
  }
  const desktop = Object.freeze({
    id: "desktop",
    label: "Mastercoin Desktop Loopback Bridge",
    available: desktopEndpoint !== null,
    transport: "loopback-http",
    endpoint: desktopEndpoint,
    capabilities: Object.freeze({
      checkout: desktopEndpoint !== null,
      draftCheckout: desktopEndpoint !== null,
      subscriptions: desktopEndpoint !== null,
      receiptVerification: desktopEndpoint !== null,
    }),
  });

  // 3) Mobile Universal Link Handoff (`mastercoin-mobile`)
  const ua = typeof nav.userAgent === "string" ? nav.userAgent : "";
  const mobileDetected =
    ctx.mobile === true ||
    /Android|iPhone|iPad|iPod|Mobile/i.test(ua);
  const mobileBaseUrl = validateHttpsBaseUrl(
    ctx.mobileUniversalBaseUrl ?? DEFAULT_MOBILE_UNIVERSAL_BASE_URL,
    "mobileUniversalBaseUrl"
  );
  const mobile = Object.freeze({
    id: "mobile",
    label: "Mastercoin Mobile Universal Link",
    available: mobileDetected,
    transport: "universal-link",
    baseUrl: mobileBaseUrl,
    customScheme: "mastercoin://",
    capabilities: Object.freeze({
      checkout: true,
      draftCheckout: true,
      subscriptions: true,
      receiptVerification: true,
    }),
  });

  // 4) Web PWA (`wallet.mastercoin.org`) deep-link fallback (always available)
  const pwaBaseUrl = validateHttpsBaseUrl(
    ctx.pwaBaseUrl ?? DEFAULT_PWA_BASE_URL,
    "pwaBaseUrl"
  );
  const pwa = Object.freeze({
    id: "pwa",
    label: "Mastercoin Web Wallet PWA",
    available: true,
    transport: "pwa-deeplink",
    baseUrl: pwaBaseUrl,
    capabilities: Object.freeze({
      checkout: true,
      draftCheckout: true,
      subscriptions: true,
      receiptVerification: true,
    }),
  });

  const ordered = [extension, desktop, mobile, pwa];
  const availableIds = ordered.filter((s) => s.available).map((s) => s.id);
  const preferred = availableIds[0];

  return Object.freeze({
    surfaces: Object.freeze({ extension, desktop, mobile, pwa }),
    availableIds: Object.freeze(availableIds),
    preferred,
  });
}

// ============================================================================
// 2. Universal Commerce Checkout Router
// ============================================================================

function buildSafeHandoffUrl(baseUrl, action, params) {
  const cleanBase = validateHttpsBaseUrl(baseUrl, "fallbackBaseUrl");
  const url = new URL(`${cleanBase}/`);
  url.searchParams.set("action", action);
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null) {
      url.searchParams.set(k, String(v));
    }
  }
  return url.toString();
}

/**
 * Fail-closed pre-validation and routing for `mastercoin://pay?`,
 * `mastercoin://escrow?`, and `mastercoin-draft://pay?` checkouts.
 */
export async function requestCommerceCheckout({
  uri,
  network = null,
  provider = null,
  fallbackBaseUrl = DEFAULT_PWA_BASE_URL,
  desktopBridgeUrl = null,
  recipient = null,
  requireSigned = false,
  fetchImpl = null,
} = {}) {
  const parsed = validateCommerceUri(uri, {
    expectedNetwork: network,
    recipient,
    requireSigned,
  });

  // Route 1: Injected provider (`window.mastercoin` extension or compatible bridge)
  if (provider !== null && provider !== undefined) {
    if (typeof provider !== "object") {
      throw new Error("provider must be an object");
    }
    if (parsed.isDraft) {
      if (typeof provider.requestDraftCheckout === "function") {
        const result = await provider.requestDraftCheckout(uri, parsed);
        return {
          ok: true,
          transport: "extension-draft",
          method: "requestDraftCheckout",
          isDraft: true,
          kind: parsed.kind,
          network: parsed.network,
          parsed,
          result,
        };
      }
      if (typeof provider.request === "function") {
        const result = await provider.request({
          method: "mastercoin_requestDraftCheckout",
          params: { checkout: uri, draft: true, network: parsed.network },
        });
        return {
          ok: true,
          transport: "extension-draft",
          method: "mastercoin_requestDraftCheckout",
          isDraft: true,
          kind: parsed.kind,
          network: parsed.network,
          parsed,
          result,
        };
      }
      throw new Error(
        "provider does not support unsigned mastercoin-draft:// checkouts (refusing to spoof draft as signed)"
      );
    }

    if (typeof provider.requestFreebayCheckout === "function") {
      const result = await provider.requestFreebayCheckout(uri);
      return {
        ok: true,
        transport: "extension",
        method: "requestFreebayCheckout",
        isDraft: false,
        kind: parsed.kind,
        network: parsed.network,
        parsed,
        result,
      };
    }
    if (typeof provider.request === "function") {
      const result = await provider.request({
        method: "mastercoin_requestFreebayCheckout",
        params: { checkout: uri },
      });
      return {
        ok: true,
        transport: "extension",
        method: "mastercoin_requestFreebayCheckout",
        isDraft: false,
        kind: parsed.kind,
        network: parsed.network,
        parsed,
        result,
      };
    }
    throw new Error("provider lacks requestFreebayCheckout / request method");
  }

  // Route 2: Mastercoin Desktop loopback bridge (strictly 127.0.0.1 only)
  if (desktopBridgeUrl !== null && desktopBridgeUrl !== undefined && desktopBridgeUrl !== "") {
    const loopbackOrigin = validateDesktopLoopbackUrl(desktopBridgeUrl);
    const endpoint = `${loopbackOrigin}/v1/commerce/checkout`;
    const body = {
      uri,
      kind: parsed.kind,
      isDraft: parsed.isDraft,
      network: parsed.network,
      amountAtomic: parsed.amountAtomic.toString(),
      asset: parsed.asset,
    };
    if (typeof fetchImpl === "function") {
      const response = await fetchImpl(endpoint, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      if (!response || !response.ok) {
        const status = response ? response.status : "unknown";
        throw new Error(`desktop loopback bridge returned HTTP ${status}`);
      }
      const result = typeof response.json === "function" ? await response.json() : null;
      return {
        ok: true,
        transport: "desktop-loopback",
        endpoint,
        isDraft: parsed.isDraft,
        kind: parsed.kind,
        network: parsed.network,
        parsed,
        result,
      };
    }
    return {
      ok: true,
      transport: "desktop-loopback",
      endpoint,
      isDraft: parsed.isDraft,
      kind: parsed.kind,
      network: parsed.network,
      parsed,
      payload: body,
    };
  }

  // Route 3: Safe HTTPS PWA deep-link fallback (`wallet.mastercoin.org`)
  const handoffUrl = buildSafeHandoffUrl(
    fallbackBaseUrl,
    parsed.isDraft ? "draft-checkout" : "checkout",
    {
      net: parsed.network,
      kind: parsed.kind,
      uri,
    }
  );
  return {
    ok: true,
    transport: "pwa-deeplink",
    isDraft: parsed.isDraft,
    kind: parsed.kind,
    network: parsed.network,
    handoffUrl,
    parsed,
  };
}

// ============================================================================
// 3. Non-Custodial Subscription Mandate Approval (`subscriptions.rs` parity)
// ============================================================================

function parseExactBigIntCap(value, fieldName) {
  if (typeof value === "number") {
    throw new Error(`${fieldName} must be a BigInt (JS numbers rejected to prevent float drift)`);
  }
  let v;
  if (typeof value === "bigint") {
    v = value;
  } else if (typeof value === "string" && isCanonicalDecimalStr(value)) {
    v = BigInt(value);
  } else {
    throw new Error(`${fieldName} must be a BigInt or canonical decimal integer string`);
  }
  if (v < MIN_ATOMIC || v > MAX_ATOMIC) {
    throw new Error(`${fieldName} (${v}) must be in Omni consensus range ${MIN_ATOMIC}..=${MAX_ATOMIC}`);
  }
  return v;
}

function parseExactUnixBigInt(value, fieldName) {
  let v;
  if (typeof value === "bigint") {
    v = value;
  } else if (typeof value === "number" && Number.isSafeInteger(value) && value >= 0) {
    v = BigInt(value);
  } else if (typeof value === "string" && isCanonicalDecimalStr(value)) {
    v = BigInt(value);
  } else {
    throw new Error(`${fieldName} must be a non-negative integer timestamp`);
  }
  if (v < 1n || v > MAX_EXPIRY_UNIX) {
    throw new Error(`${fieldName} (${v}) out of valid UNIX timestamp range 1..=${MAX_EXPIRY_UNIX}`);
  }
  return v;
}

/**
 * Validates `subscriptions.rs` mandate invariants fail-closed.
 */
export function validateSubscriptionMandate(mandate) {
  if (!mandate || typeof mandate !== "object" || Array.isArray(mandate)) {
    throw new Error("mandate must be a non-null object");
  }

  const version = mandate.version ?? SUBSCRIPTION_MANDATE_VERSION;
  if (version !== SUBSCRIPTION_MANDATE_VERSION) {
    throw new Error(`unsupported mandate version ${version} (expected ${SUBSCRIPTION_MANDATE_VERSION})`);
  }

  // Zero protocol fee invariant (`protocolFeeBps === 0`).
  if (mandate.protocolFeeBps !== 0) {
    throw new Error(
      `protocolFeeBps must be strictly 0 (Mastercoin subscriptions enforce 0% protocol fee, got ${String(mandate.protocolFeeBps)})`
    );
  }
  if (mandate.protocol_fee_bps !== undefined && mandate.protocol_fee_bps !== 0) {
    throw new Error("protocol_fee_bps must be strictly 0");
  }

  if (!isCanonicalHash32Hex(mandate.mandateId) || /^0{64}$/.test(mandate.mandateId)) {
    throw new Error("mandateId must be a non-zero 64-char lowercase hex string");
  }
  if (!isValidCompressedPubkeyHex(mandate.buyerPubkey)) {
    throw new Error("buyerPubkey must be a 33-byte compressed secp256k1 pubkey hex");
  }
  if (!isValidCompressedPubkeyHex(mandate.merchantPubkey)) {
    throw new Error("merchantPubkey must be a 33-byte compressed secp256k1 pubkey hex");
  }
  if (mandate.buyerPubkey === mandate.merchantPubkey) {
    throw new Error("buyerPubkey and merchantPubkey must be distinct");
  }

  const network = normalizeNetwork(mandate.network, "mandate.network");

  if (
    !Number.isSafeInteger(mandate.propertyId) ||
    mandate.propertyId < 1 ||
    mandate.propertyId > 0xffffffff
  ) {
    throw new Error("propertyId must be an integer in 1..=4294967295");
  }

  const maxPerPeriodAtomic = parseExactBigIntCap(mandate.maxPerPeriodAtomic, "maxPerPeriodAtomic");
  const maxLifetimeAtomic = parseExactBigIntCap(mandate.maxLifetimeAtomic, "maxLifetimeAtomic");
  if (maxLifetimeAtomic < maxPerPeriodAtomic) {
    throw new Error(
      `maxLifetimeAtomic (${maxLifetimeAtomic}) must be >= maxPerPeriodAtomic (${maxPerPeriodAtomic})`
    );
  }

  let periodSeconds;
  if (typeof mandate.periodSeconds === "bigint") {
    if (
      mandate.periodSeconds < BigInt(MIN_SUBSCRIPTION_PERIOD_SECONDS) ||
      mandate.periodSeconds > BigInt(MAX_SUBSCRIPTION_PERIOD_SECONDS)
    ) {
      throw new Error(
        `periodSeconds (${mandate.periodSeconds}) must be in ${MIN_SUBSCRIPTION_PERIOD_SECONDS}..=${MAX_SUBSCRIPTION_PERIOD_SECONDS}`
      );
    }
    periodSeconds = Number(mandate.periodSeconds);
  } else if (
    typeof mandate.periodSeconds === "number" &&
    Number.isSafeInteger(mandate.periodSeconds) &&
    mandate.periodSeconds >= MIN_SUBSCRIPTION_PERIOD_SECONDS &&
    mandate.periodSeconds <= MAX_SUBSCRIPTION_PERIOD_SECONDS
  ) {
    periodSeconds = mandate.periodSeconds;
  } else {
    throw new Error(
      `periodSeconds must be an integer in ${MIN_SUBSCRIPTION_PERIOD_SECONDS}..=${MAX_SUBSCRIPTION_PERIOD_SECONDS}`
    );
  }

  const startUnix = parseExactUnixBigInt(mandate.startUnix, "startUnix");
  const expiresAtUnix = parseExactUnixBigInt(mandate.expiresAtUnix, "expiresAtUnix");
  if (expiresAtUnix <= startUnix) {
    throw new Error(`expiresAtUnix (${expiresAtUnix}) must be strictly greater than startUnix (${startUnix})`);
  }

  if (typeof mandate.merchantLabel !== "string") {
    throw new Error("merchantLabel must be a string");
  }
  assertNoControlChars(mandate.merchantLabel, "merchantLabel");
  const labelBytes = utf8ToBytes(mandate.merchantLabel);
  if (labelBytes.length === 0 || labelBytes.length > MAX_SUBSCRIPTION_LABEL_LEN) {
    throw new Error(`merchantLabel UTF-8 length must be in 1..=${MAX_SUBSCRIPTION_LABEL_LEN}`);
  }
  if (mandate.merchantLabel.trim().length === 0) {
    throw new Error("merchantLabel must contain at least one non-whitespace character");
  }

  validateMastercoinAddress(mandate.merchantReceiveAddress, {
    expectedNetwork: network,
    forbidMainnetWitness: true,
    fieldName: "merchantReceiveAddress",
  });

  if (mandate.buyerRefundOrChangeAddress !== undefined && mandate.buyerRefundOrChangeAddress !== null) {
    validateMastercoinAddress(mandate.buyerRefundOrChangeAddress, {
      expectedNetwork: network,
      forbidMainnetWitness: false,
      fieldName: "buyerRefundOrChangeAddress",
    });
    if (mandate.buyerRefundOrChangeAddress === mandate.merchantReceiveAddress) {
      throw new Error("merchantReceiveAddress must not equal buyerRefundOrChangeAddress");
    }
  }

  const autoApproveUnderCap = mandate.autoApproveUnderCap ?? false;
  if (typeof autoApproveUnderCap !== "boolean") {
    throw new Error("autoApproveUnderCap must be a boolean");
  }

  return Object.freeze({
    version,
    protocolFeeBps: 0,
    mandateId: mandate.mandateId,
    buyerPubkey: mandate.buyerPubkey,
    merchantPubkey: mandate.merchantPubkey,
    merchantReceiveAddress: mandate.merchantReceiveAddress,
    buyerRefundOrChangeAddress: mandate.buyerRefundOrChangeAddress ?? null,
    network,
    propertyId: mandate.propertyId,
    maxPerPeriodAtomic,
    maxLifetimeAtomic,
    periodSeconds,
    startUnix,
    expiresAtUnix,
    merchantLabel: mandate.merchantLabel,
    autoApproveUnderCap,
  });
}

const BRIDGE_MANDATE_DOMAIN = "Mastercoin:BridgeMandate:v1\0";
const TRACKER_IN_FLIGHT = new WeakMap();

export function computeMandateFingerprint(validated) {
  const canonical = [
    String(validated.version ?? SUBSCRIPTION_MANDATE_VERSION),
    String(validated.protocolFeeBps ?? 0),
    String(validated.buyerPubkey ?? ""),
    String(validated.merchantPubkey ?? ""),
    String(validated.merchantReceiveAddress ?? ""),
    String(validated.buyerRefundOrChangeAddress ?? ""),
    String(validated.network ?? ""),
    String(validated.propertyId ?? ""),
    String(validated.maxPerPeriodAtomic ?? ""),
    String(validated.maxLifetimeAtomic ?? ""),
    String(validated.periodSeconds ?? ""),
    String(validated.startUnix ?? ""),
    String(validated.expiresAtUnix ?? ""),
    String(validated.merchantLabel ?? ""),
    String(Boolean(validated.autoApproveUnderCap)),
  ].join("\x1f");
  const prefix = utf8ToBytes(BRIDGE_MANDATE_DOMAIN);
  const body = utf8ToBytes(canonical);
  const preimage = new Uint8Array(prefix.length + body.length);
  preimage.set(prefix, 0);
  preimage.set(body, prefix.length);
  return sha256Hex(preimage);
}

export function createMandateReplayTracker({ maxEntries = 256 } = {}) {
  if (!Number.isInteger(maxEntries) || maxEntries < 1) {
    throw new RangeError("maxEntries must be a positive integer");
  }
  const idOrder = [];
  const consumedIds = new Set();
  const fpOrder = [];
  const consumedFingerprints = new Set();
  const inFlight = new Set();

  function recordBounded(set, order, val) {
    if (typeof val !== "string" || val.length === 0 || set.has(val)) return;
    if (order.length >= maxEntries) {
      const oldest = order.shift();
      set.delete(oldest);
    }
    set.add(val);
    order.push(val);
  }

  const tracker = {
    isConsumed(mandate) {
      if (!mandate || typeof mandate !== "object") return false;
      if (typeof mandate.mandateId === "string" && consumedIds.has(mandate.mandateId)) return true;
      const fp = computeMandateFingerprint(mandate);
      return consumedFingerprints.has(fp);
    },
    isInFlight(mandateId) {
      return typeof mandateId === "string" && inFlight.has(mandateId);
    },
    record(mandate) {
      if (!mandate || typeof mandate !== "object") {
        throw new Error("mandate object required for replay tracking");
      }
      const fp = computeMandateFingerprint(mandate);
      recordBounded(consumedIds, idOrder, mandate.mandateId);
      recordBounded(consumedFingerprints, fpOrder, fp);
    },
    size() {
      return consumedIds.size;
    },
  };
  TRACKER_IN_FLIGHT.set(tracker, inFlight);
  return tracker;
}

function isMandateIdInOption(consumedMandateIds, mandateId) {
  if (!consumedMandateIds) return false;
  if (consumedMandateIds instanceof Set) return consumedMandateIds.has(mandateId);
  if (Array.isArray(consumedMandateIds)) return consumedMandateIds.includes(mandateId);
  return false;
}

/**
 * Validates `subscriptions.rs` invariants before routing a subscription mandate
 * approval request to `provider.requestSubscriptionMandate` (or PWA fallback).
 * Enforces optional replay / concurrent duplicate-submission refusal fail-closed.
 */
export async function requestSubscriptionApproval({
  mandate,
  provider = null,
  fallbackBaseUrl = DEFAULT_PWA_BASE_URL,
  replayTracker = null,
  consumedMandateIds = null,
} = {}) {
  const validated = validateSubscriptionMandate(mandate);

  if (
    isMandateIdInOption(consumedMandateIds, validated.mandateId) ||
    (replayTracker &&
      (replayTracker.isConsumed(validated) || replayTracker.isInFlight(validated.mandateId)))
  ) {
    throw new Error(
      "Subscription mandate replay or duplicate submission refused: mandate was already submitted/consumed"
    );
  }

  const inFlightSet = replayTracker ? TRACKER_IN_FLIGHT.get(replayTracker) : null;
  if (inFlightSet) inFlightSet.add(validated.mandateId);

  try {
    if (provider !== null && provider !== undefined) {
      if (typeof provider !== "object") {
        throw new Error("provider must be an object");
      }
      if (typeof provider.requestSubscriptionMandate === "function") {
        const result = await provider.requestSubscriptionMandate(validated);
        if (replayTracker && !(result && typeof result === "object" && result.ok === false)) {
          replayTracker.record(validated);
        }
        return {
          ok: true,
          transport: "extension",
          method: "requestSubscriptionMandate",
          mandate: validated,
          result,
        };
      }
      if (typeof provider.request === "function") {
        const wireMandate = {
          ...validated,
          maxPerPeriodAtomic: validated.maxPerPeriodAtomic.toString(),
          maxLifetimeAtomic: validated.maxLifetimeAtomic.toString(),
          startUnix: validated.startUnix.toString(),
          expiresAtUnix: validated.expiresAtUnix.toString(),
        };
        const result = await provider.request({
          method: "mastercoin_requestSubscriptionMandate",
          params: { mandate: wireMandate },
        });
        if (replayTracker && !(result && typeof result === "object" && result.ok === false)) {
          replayTracker.record(validated);
        }
        return {
          ok: true,
          transport: "extension",
          method: "mastercoin_requestSubscriptionMandate",
          mandate: validated,
          result,
        };
      }
      throw new Error("provider lacks requestSubscriptionMandate / request method");
    }

    const handoffUrl = buildSafeHandoffUrl(fallbackBaseUrl, "subscription-mandate", {
      net: validated.network,
      mandateId: validated.mandateId,
      propertyId: validated.propertyId,
      maxPerPeriod: validated.maxPerPeriodAtomic.toString(),
      maxLifetime: validated.maxLifetimeAtomic.toString(),
      periodSeconds: validated.periodSeconds,
      protocolFeeBps: 0,
    });
    if (replayTracker) {
      replayTracker.record(validated);
    }
    return {
      ok: true,
      transport: "pwa-deeplink",
      mandate: validated,
      handoffUrl,
    };
  } finally {
    if (inFlightSet) inFlightSet.delete(validated.mandateId);
  }
}

// ============================================================================
// 4. Offline RFC 9162 SHA-256 (0x00 / 0x01) Merkle Receipt Verifier
// ============================================================================

function rfc9162Split(count) {
  let k = 1;
  while (k * 2 < count) {
    k *= 2;
  }
  return k;
}

/**
 * Standard RFC 9162 leaf hash: `SHA-256(0x00 || leafBytes)`.
 */
export function rfc9162LeafHashRaw(leafData) {
  const bytes = leafData instanceof Uint8Array ? leafData : utf8ToBytes(leafData);
  return sha256Bytes(concatBytes(new Uint8Array([0x00]), bytes));
}

/**
 * Mastercoin Ductor / Property MLS RFC 9162 chain-hash leaf:
 * `SHA-256("\x00msc-chain-hash-v1\n" || utf8(chainHashHex))`
 * (exact parity with `property_mls_engine.mjs`).
 */
export function rfc9162ChainLeafHash(chainHashHex) {
  if (!isCanonicalHash32Hex(chainHashHex)) {
    throw new Error("chainHashHex must be 64 lowercase hex characters");
  }
  return sha256Bytes(
    concatBytes(utf8ToBytes(RFC9162_CHAIN_LEAF_LABEL), utf8ToBytes(chainHashHex))
  );
}

/**
 * RFC 9162 internal node hash: `SHA-256(0x01 || left32 || right32)`.
 */
export function rfc9162NodeHash(leftBytes, rightBytes) {
  if (!(leftBytes instanceof Uint8Array) || leftBytes.length !== 32) {
    throw new Error("left node hash must be 32 bytes");
  }
  if (!(rightBytes instanceof Uint8Array) || rightBytes.length !== 32) {
    throw new Error("right node hash must be 32 bytes");
  }
  return sha256Bytes(concatBytes(new Uint8Array([0x01]), leftBytes, rightBytes));
}

function merkleRootFromLeaves(leaves) {
  if (leaves.length === 1) {
    return leaves[0];
  }
  const k = rfc9162Split(leaves.length);
  const left = merkleRootFromLeaves(leaves.slice(0, k));
  const right = merkleRootFromLeaves(leaves.slice(k));
  return rfc9162NodeHash(left, right);
}

function merklePathFromLeaves(leaves, index) {
  if (leaves.length === 1) {
    return [];
  }
  const k = rfc9162Split(leaves.length);
  if (index < k) {
    const p = merklePathFromLeaves(leaves.slice(0, k), index);
    p.push(bytesToHex(merkleRootFromLeaves(leaves.slice(k))));
    return p;
  }
  const p = merklePathFromLeaves(leaves.slice(k), index - k);
  p.push(bytesToHex(merkleRootFromLeaves(leaves.slice(0, k))));
  return p;
}

export function computeRfc9162MerkleRoot(items, { mode = "raw" } = {}) {
  if (!Array.isArray(items) || items.length === 0 || items.length > MAX_DUCTOR_WITNESS_WINDOW) {
    throw new Error(`Merkle window must have 1..=${MAX_DUCTOR_WITNESS_WINDOW} leaves`);
  }
  const leaves = items.map((item) =>
    mode === "msc-chain-hash-v1" ? rfc9162ChainLeafHash(item) : rfc9162LeafHashRaw(item)
  );
  return merkleRootFromLeaves(leaves);
}

export function computeRfc9162InclusionPath(items, index, { mode = "raw" } = {}) {
  if (!Array.isArray(items) || items.length === 0 || items.length > MAX_DUCTOR_WITNESS_WINDOW) {
    throw new Error(`Merkle window must have 1..=${MAX_DUCTOR_WITNESS_WINDOW} leaves`);
  }
  if (!Number.isInteger(index) || index < 0 || index >= items.length) {
    throw new Error(`leaf index ${index} out of bounds 0..=${items.length - 1}`);
  }
  const leaves = items.map((item) =>
    mode === "msc-chain-hash-v1" ? rfc9162ChainLeafHash(item) : rfc9162LeafHashRaw(item)
  );
  return merklePathFromLeaves(leaves, index);
}

function reconstructRfc9162Root(index, count, leafBytes, pathHex) {
  if (count === 1 && pathHex.length === 0) {
    return leafBytes;
  }
  if (count === 1 || pathHex.length === 0) {
    throw new Error("invalid RFC 9162 inclusion path length");
  }
  const lastIdx = pathHex.length - 1;
  const sibHex = pathHex[lastIdx];
  if (!isCanonicalHash32Hex(sibHex)) {
    throw new Error("invalid RFC 9162 sibling hash hex");
  }
  const siblingBytes = hexToBytes(sibHex, 32);
  const k = rfc9162Split(count);
  if (index < k) {
    const inner = reconstructRfc9162Root(index, k, leafBytes, pathHex.slice(0, lastIdx));
    return rfc9162NodeHash(inner, siblingBytes);
  }
  const inner = reconstructRfc9162Root(index - k, count - k, leafBytes, pathHex.slice(0, lastIdx));
  return rfc9162NodeHash(siblingBytes, inner);
}

/**
 * Offline RFC 9162 SHA-256 (`0x00`/`0x01`) Merkle inclusion proof verifier.
 */
export function verifyRfc9162InclusionPath({
  index,
  count,
  chainHashHex = null,
  leafBytes = null,
  leafHex = null,
  leafData = null,
  merkleProof,
  expectedRootHex,
} = {}) {
  if (!Number.isInteger(count) || count < 1 || count > MAX_DUCTOR_WITNESS_WINDOW) {
    return { valid: false, reason: "invalid_tree_size", computedRootHex: null };
  }
  if (!Number.isInteger(index) || index < 0 || index >= count) {
    return { valid: false, reason: "invalid_leaf_index", computedRootHex: null };
  }
  if (!Array.isArray(merkleProof)) {
    return { valid: false, reason: "missing_merkle_proof", computedRootHex: null };
  }
  if (!isCanonicalHash32Hex(expectedRootHex) || /^0{64}$/.test(expectedRootHex)) {
    return { valid: false, reason: "invalid_expected_root", computedRootHex: null };
  }

  try {
    let leafHash;
    if (chainHashHex !== null && chainHashHex !== undefined) {
      leafHash = rfc9162ChainLeafHash(chainHashHex);
    } else if (leafBytes instanceof Uint8Array) {
      leafHash = rfc9162LeafHashRaw(leafBytes);
    } else if (typeof leafHex === "string") {
      leafHash = rfc9162LeafHashRaw(hexToBytes(leafHex));
    } else if (typeof leafData === "string") {
      leafHash = rfc9162LeafHashRaw(utf8ToBytes(leafData));
    } else {
      return { valid: false, reason: "missing_leaf_preimage", computedRootHex: null };
    }

    const computed = reconstructRfc9162Root(index, count, leafHash, merkleProof);
    const computedRootHex = bytesToHex(computed);
    const expectedBytes = hexToBytes(expectedRootHex, 32);
    const matched = ctEqBytes(computed, expectedBytes);
    return {
      valid: matched,
      reason: matched ? null : "merkle_root_mismatch",
      computedRootHex,
    };
  } catch (err) {
    return {
      valid: false,
      reason: err instanceof Error ? err.message : "verification_error",
      computedRootHex: null,
    };
  }
}

/**
 * Verifies a commerce receipt offline using RFC 9162 SHA-256 (`0x00`/`0x01`)
 * Merkle inclusion proofs, and optionally delegates to
 * `provider.verifyCommerceReceipt(receipt)` with strict fail-closed cross-check:
 *   - If local cryptographic proof fails, ALWAYS returns `valid: false` even if
 *     a malicious/compromised provider claims `valid: true`.
 *   - If local proof passes but provider disagrees (`valid: false`), also fails
 *     closed (`valid: false`, `providerDisagreement: true`).
 */
export async function verifyReceiptAcrossWallets({ receipt, provider = null } = {}) {
  if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) {
    return {
      valid: false,
      localValid: false,
      providerChecked: false,
      providerValid: null,
      providerDisagreement: false,
      computedRootHex: null,
      reason: "invalid_receipt_object",
    };
  }

  const index = receipt.leafIndex ?? receipt.index;
  const count = receipt.treeSize ?? receipt.count;
  const merkleProof = receipt.merkleProof ?? receipt.auditPath ?? receipt.pathHex;
  const expectedRootHex = receipt.merkleRootHex ?? receipt.expectedRootHex ?? receipt.rootHex;

  const local = verifyRfc9162InclusionPath({
    index,
    count,
    chainHashHex: receipt.chainHashHex ?? null,
    leafBytes: receipt.leafBytes ?? null,
    leafHex: receipt.leafHex ?? null,
    leafData: receipt.leafData ?? null,
    merkleProof,
    expectedRootHex,
  });

  let providerChecked = false;
  let providerValid = null;
  let providerError = null;

  if (provider !== null && provider !== undefined) {
    if (typeof provider !== "object") {
      return {
        valid: false,
        localValid: local.valid,
        providerChecked: false,
        providerValid: null,
        providerDisagreement: false,
        computedRootHex: local.computedRootHex,
        reason: "invalid_provider",
      };
    }

    if (typeof provider.verifyCommerceReceipt === "function" || typeof provider.request === "function") {
      providerChecked = true;
      try {
        const res =
          typeof provider.verifyCommerceReceipt === "function"
            ? await provider.verifyCommerceReceipt(receipt)
            : await provider.request({
                method: "mastercoin_verifyCommerceReceipt",
                params: { receipt },
              });
        if (typeof res === "boolean") {
          providerValid = res;
        } else if (res && typeof res === "object") {
          providerValid = res.valid === true || res.ok === true;
        } else {
          providerValid = false;
        }
      } catch (err) {
        providerValid = false;
        providerError = err instanceof Error ? err.message : String(err);
      }
    }
  }

  const providerDisagreement = providerChecked && providerValid !== local.valid;

  // Fail closed: local cryptographic proof MUST hold, and if a provider was
  // consulted, it MUST agree with the local proof.
  if (!local.valid) {
    return {
      valid: false,
      localValid: false,
      providerChecked,
      providerValid,
      providerDisagreement,
      computedRootHex: local.computedRootHex,
      reason: providerDisagreement
        ? "provider_disagreed_with_local_merkle_proof"
        : local.reason,
      providerError,
    };
  }

  if (providerChecked && !providerValid) {
    return {
      valid: false,
      localValid: true,
      providerChecked: true,
      providerValid: false,
      providerDisagreement: true,
      computedRootHex: local.computedRootHex,
      reason: providerError
        ? `provider_verification_error: ${providerError}`
        : "provider_rejected_locally_valid_receipt",
      providerError,
    };
  }

  return {
    valid: true,
    localValid: true,
    providerChecked,
    providerValid,
    providerDisagreement: false,
    computedRootHex: local.computedRootHex,
    reason: null,
    providerError: null,
  };
}
