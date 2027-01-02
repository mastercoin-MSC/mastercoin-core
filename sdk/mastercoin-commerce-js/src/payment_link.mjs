/**
 * Canonical `mastercoin-draft://pay?` payment link builder, strict parser, and validator.
 *
 * Matches the canonical parameter order, token rules, and 4-byte checksum of
 * `rust/crates/mastercoin-escrow/src/commerce_link.rs` and
 * `contrib/mastercoin/merchant-bridge/merchant_bridge.py`:
 *
 *   CS = SHA256("Mastercoin:CommerceLinkCS:v1\0" || payload_without_cs)[0..4]
 *
 * Enforces:
 * - Exact BigInt atomic amounts in `1n..=9223372036854775807n` (`i64::MAX`)
 * - Strict canonical parameter order: `pk, asset, amt, net, rails, exp, [dest], [onion], [memo], cs`
 * - Strict RFC 3986 URL encoding for optional free-text `memo` (rejects malformed `%` escapes and control chars)
 * - Rejection of duplicate query keys, unknown keys (including `sig`), fragments, extra `?`, and control chars
 * - Rejection of retired address prefixes (`mscp1`, `tmscp1`, `smscp1`, `rmscp1`, `mscq1`, `mscpool1`)
 * - Rejection of cross-network mismatches (both destination-address vs `net`, and `net` vs `expectedNetwork`)
 */

import {
  MAX_ATOMIC,
  MAX_U64,
  MIN_ATOMIC,
  VALID_NETWORKS,
  constantTimeEqual,
  hasControlChars,
  isAscii,
  isCanonicalLowerHex,
  isValidCompressedPubkeyHex,
  parseExactBigInt,
  sha256Hex,
} from "./crypto.mjs";

export const DRAFT_SCHEME_PREFIX = "mastercoin-draft://pay?";
export const CS_DOMAIN = "Mastercoin:CommerceLinkCS:v1\0";
export const DEFAULT_DRAFT_PK = "00".repeat(33);
export const MAX_URI_LEN = 2048;
export const MAX_RAILS = 16;
export const MAX_MEMO_BYTES = 256;

export const RETIRED_PREFIXES = Object.freeze([
  "mscp1",
  "tmscp1",
  "smscp1",
  "rmscp1",
  "mscq1",
  "mscpool1",
]);

const URI_TOKEN_RE = /^[A-Za-z0-9._:-]+$/;
const ONION_STEM_RE = /^[a-z2-7]{56}$/;
const CANONICAL_DEC_RE = /^(?:0|[1-9][0-9]*)$/;
const STRICT_DEST_RE = /^[A-Za-z0-9]{14,128}$/;

const PARAM_RANKS = Object.freeze({
  pk: 0,
  asset: 1,
  amt: 2,
  net: 3,
  rails: 4,
  exp: 5,
  dest: 6,
  onion: 7,
  memo: 8,
  cs: 9,
});

const REQUIRED_PARAMS = Object.freeze([
  "pk",
  "asset",
  "amt",
  "net",
  "rails",
  "exp",
  "cs",
]);

/**
 * Detect if a string contains or starts with any retired Mastercoin address prefix.
 * @param {string} value
 * @returns {string | null} The matched retired prefix, or null if clean.
 */
export function detectRetiredPrefix(value) {
  if (typeof value !== "string" || value.length === 0) return null;
  const lower = value.toLowerCase();
  for (const prefix of RETIRED_PREFIXES) {
    if (lower.startsWith(prefix)) {
      return prefix;
    }
    // Also detect retired prefix embedded as a standalone token after delimiters
    const idx = lower.indexOf(prefix);
    if (idx > 0) {
      const prev = lower[idx - 1];
      if (!/[a-z0-9]/.test(prev)) {
        return prefix;
      }
    }
  }
  return null;
}

/**
 * Validate that a destination address does not use a retired prefix and matches `net`.
 * @param {string} dest
 * @param {string} net
 */
export function validateDestinationForNetwork(dest, net) {
  if (typeof dest !== "string" || !STRICT_DEST_RE.test(dest)) {
    throw new Error(`Invalid destination address format: ${dest}`);
  }
  const retired = detectRetiredPrefix(dest);
  if (retired) {
    throw new Error(`Retired address prefix "${retired}" is forbidden`);
  }
  const lower = dest.toLowerCase();

  // Check network-specific prefixes
  const isMainnetPrefix =
    lower.startsWith("msc1") ||
    lower.startsWith("bc1") ||
    dest.startsWith("1") ||
    dest.startsWith("3");
  const isSignetPrefix =
    lower.startsWith("smsc1") ||
    lower.startsWith("tb1");
  const isRegtestPrefix =
    lower.startsWith("rmsc1") ||
    lower.startsWith("bcrt1");
  const isTestLegacyPrefix =
    dest.startsWith("m") ||
    dest.startsWith("n") ||
    dest.startsWith("2");

  if (net === "mainnet") {
    if (!isMainnetPrefix || isSignetPrefix || isRegtestPrefix) {
      throw new Error(`Cross-network destination mismatch: address "${dest}" is not valid for mainnet`);
    }
  } else if (net === "signet") {
    if (isMainnetPrefix || isRegtestPrefix || (!isSignetPrefix && !isTestLegacyPrefix)) {
      throw new Error(`Cross-network destination mismatch: address "${dest}" is not valid for signet`);
    }
  } else if (net === "regtest") {
    if (isMainnetPrefix || isSignetPrefix || (!isRegtestPrefix && !isTestLegacyPrefix)) {
      throw new Error(`Cross-network destination mismatch: address "${dest}" is not valid for regtest`);
    }
  } else {
    throw new Error(`Unsupported network: ${net}`);
  }
}

/**
 * Validate a URI token (`[A-Za-z0-9._:-]`, 1..=maxLen chars).
 * @param {unknown} token
 * @param {number} [maxLen=32]
 * @returns {boolean}
 */
export function isValidUriToken(token, maxLen = 32) {
  return (
    typeof token === "string" &&
    token.length >= 1 &&
    token.length <= maxLen &&
    URI_TOKEN_RE.test(token)
  );
}

/**
 * Validate a Tor v3 onion endpoint (`<56-char-base32>.onion:<port>`).
 * @param {unknown} endpoint
 * @returns {boolean}
 */
export function isValidV3OnionEndpoint(endpoint) {
  if (typeof endpoint !== "string") return false;
  const colonIdx = endpoint.lastIndexOf(":");
  if (colonIdx <= 0) return false;
  const host = endpoint.slice(0, colonIdx);
  const portStr = endpoint.slice(colonIdx + 1);
  if (!CANONICAL_DEC_RE.test(portStr)) return false;
  const port = Number(portStr);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return false;
  if (!host.endsWith(".onion")) return false;
  const stem = host.slice(0, -6);
  return ONION_STEM_RE.test(stem);
}

/**
 * Validate a draft pubkey: either the explicit all-zero unsigned draft placeholder
 * (`"00".repeat(33)`) or a valid 33-byte compressed secp256k1 pubkey.
 * @param {unknown} pk
 * @returns {boolean}
 */
export function isValidDraftPubkey(pk) {
  return pk === DEFAULT_DRAFT_PK || isValidCompressedPubkeyHex(pk);
}

/**
 * Strict RFC 3986 percent-encoder (also encodes `!`, `'`, `(`, `)`, `*` to uppercase `%XX`).
 * Rejects strings containing ASCII control characters.
 * @param {string} value
 * @returns {string}
 */
export function encodeStrictUriComponent(value) {
  if (typeof value !== "string") {
    throw new TypeError("URI component must be a string");
  }
  if (hasControlChars(value)) {
    throw new Error("Control characters are forbidden in URI components");
  }
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (ch) => "%" + ch.charCodeAt(0).toString(16).toUpperCase().padStart(2, "0"),
  );
}

/**
 * Strict RFC 3986 percent-decoder.
 * Rejects malformed `%` escapes, lowercase hex escapes (non-canonical),
 * raw whitespace, and decoded control characters.
 * @param {string} encoded
 * @returns {string}
 */
export function decodeStrictUriComponent(encoded) {
  if (typeof encoded !== "string" || !isAscii(encoded)) {
    throw new Error("Encoded URI component must be ASCII");
  }
  for (let i = 0; i < encoded.length; i++) {
    const c = encoded.charCodeAt(i);
    if (c <= 0x20 || c === 0x7f) {
      throw new Error("Control or whitespace character in encoded URI component");
    }
    if (encoded[i] === "%") {
      const hex = encoded.slice(i + 1, i + 3);
      if (!/^[0-9A-F]{2}$/.test(hex)) {
        throw new Error(`Non-canonical or malformed percent-encoding: %${hex}`);
      }
      const byteVal = parseInt(hex, 16);
      if (byteVal < 0x20 || byteVal === 0x7f) {
        throw new Error("Percent-encoded control character rejected");
      }
      i += 2;
    }
  }
  let decoded;
  try {
    decoded = decodeURIComponent(encoded);
  } catch {
    throw new Error("Invalid UTF-8 percent-encoding");
  }
  if (hasControlChars(decoded)) {
    throw new Error("Decoded value contains control characters");
  }
  return decoded;
}

/**
 * Compute the 4-byte (8 lowercase hex chars) commerce link checksum:
 * `SHA256("Mastercoin:CommerceLinkCS:v1\0" || payloadWithoutCs)[0..4]`.
 * @param {string} payloadWithoutCs
 * @returns {string}
 */
export function computeCommerceLinkChecksum(payloadWithoutCs) {
  if (typeof payloadWithoutCs !== "string" || !isAscii(payloadWithoutCs)) {
    throw new Error("Commerce link payload must be ASCII");
  }
  return sha256Hex(CS_DOMAIN + payloadWithoutCs).slice(0, 8);
}

/**
 * Compute deterministic 32-byte memo commitment `SHA256(gtin14 + ":" + sku)`
 * matching `merchant_bridge.py::compute_memo_hash`.
 * @param {string} gtin14
 * @param {string} sku
 * @returns {string}
 */
export function computeMemoHash(gtin14, sku) {
  if (typeof gtin14 !== "string" || typeof sku !== "string" || !gtin14 || !sku) {
    throw new Error("gtin14 and sku must be non-empty strings");
  }
  if (hasControlChars(gtin14) || hasControlChars(sku)) {
    throw new Error("Control characters forbidden in gtin14 or sku");
  }
  return sha256Hex(`${gtin14}:${sku}`);
}

/**
 * Build a canonical `mastercoin-draft://pay?` URI.
 *
 * @param {{
 *   pk?: string,
 *   asset: string,
 *   amt: bigint | number | string,
 *   net?: "mainnet" | "signet" | "regtest",
 *   rails?: string[],
 *   exp?: bigint | number | string,
 *   dest?: string,
 *   onion?: string,
 *   memo?: string,
 * }} params
 * @returns {string}
 */
export function buildPaymentLink(params) {
  if (!params || typeof params !== "object") {
    throw new TypeError("params must be an object");
  }

  const pk = params.pk ?? DEFAULT_DRAFT_PK;
  const asset = params.asset;
  const net = params.net ?? "mainnet";
  const rails = params.rails ?? ["btc-ln", "msc-shielded"];
  const exp = parseExactBigInt(params.exp ?? 1n, {
    min: 1n,
    max: MAX_U64,
    name: "exp",
  });
  const amt = parseExactBigInt(params.amt, {
    min: MIN_ATOMIC,
    max: MAX_ATOMIC,
    name: "amt",
  });

  if (!isValidDraftPubkey(pk)) {
    throw new Error(
      "Invalid pk: expected 33-byte compressed secp256k1 pubkey or all-zero draft placeholder",
    );
  }
  if (!isValidUriToken(asset, 32)) {
    throw new Error(`Invalid asset token: ${asset}`);
  }
  if (detectRetiredPrefix(asset)) {
    throw new Error(`Retired prefix forbidden in asset: ${asset}`);
  }
  if (typeof net !== "string" || !VALID_NETWORKS.includes(net)) {
    throw new Error(`Unsupported network: ${net}`);
  }
  if (!Array.isArray(rails) || rails.length < 1 || rails.length > MAX_RAILS) {
    throw new Error(`rails must be an array of 1..=${MAX_RAILS} tokens`);
  }
  const seenRails = new Set();
  for (const r of rails) {
    if (!isValidUriToken(r, 32)) {
      throw new Error(`Invalid rail token: ${r}`);
    }
    if (detectRetiredPrefix(r)) {
      throw new Error(`Retired prefix forbidden in rail: ${r}`);
    }
    if (seenRails.has(r)) {
      throw new Error(`Duplicate rail token: ${r}`);
    }
    seenRails.add(r);
  }

  let payload =
    `${DRAFT_SCHEME_PREFIX}` +
    `pk=${pk}` +
    `&asset=${asset}` +
    `&amt=${amt.toString()}` +
    `&net=${net}` +
    `&rails=${rails.join(",")}` +
    `&exp=${exp.toString()}`;

  if (params.dest !== undefined && params.dest !== null) {
    validateDestinationForNetwork(params.dest, net);
    payload += `&dest=${params.dest}`;
  }

  if (params.onion !== undefined && params.onion !== null) {
    if (!isValidV3OnionEndpoint(params.onion)) {
      throw new Error(`Invalid Tor v3 onion endpoint: ${params.onion}`);
    }
    payload += `&onion=${params.onion}`;
  }

  if (params.memo !== undefined && params.memo !== null) {
    if (typeof params.memo !== "string" || params.memo.length === 0) {
      throw new Error("memo must be a non-empty string when provided");
    }
    if (hasControlChars(params.memo)) {
      throw new Error("Control characters are forbidden in memo");
    }
    if (detectRetiredPrefix(params.memo)) {
      throw new Error("Retired prefix forbidden in memo");
    }
    const memoBytes = new TextEncoder().encode(params.memo);
    if (memoBytes.length > MAX_MEMO_BYTES) {
      throw new Error(`memo exceeds ${MAX_MEMO_BYTES} UTF-8 bytes`);
    }
    const encodedMemo = isCanonicalLowerHex(params.memo, 32)
      ? params.memo
      : encodeStrictUriComponent(params.memo);
    payload += `&memo=${encodedMemo}`;
  }

  const cs = computeCommerceLinkChecksum(payload);
  const uri = `${payload}&cs=${cs}`;
  if (uri.length > MAX_URI_LEN) {
    throw new Error(`Payment link exceeds MAX_URI_LEN (${MAX_URI_LEN})`);
  }
  return uri;
}

/**
 * Strictly parse and validate a `mastercoin-draft://pay?` URI.
 * Throws an Error on any structural, encoding, ordering, checksum, retired-prefix,
 * or cross-network violation.
 *
 * @param {string} uri
 * @param {{ expectedNetwork?: "mainnet" | "signet" | "regtest", nowUnix?: bigint | number | string }} [options]
 * @returns {{
 *   scheme: "mastercoin-draft",
 *   pk: string,
 *   isDraftPlaceholderPk: boolean,
 *   asset: string,
 *   amt: bigint,
 *   net: "mainnet" | "signet" | "regtest",
 *   rails: string[],
 *   exp: bigint,
 *   dest: string | null,
 *   onion: string | null,
 *   memo: string | null,
 *   cs: string,
 *   canonicalUri: string,
 * }}
 */
export function parsePaymentLink(uri, options = {}) {
  if (typeof uri !== "string") {
    throw new TypeError("Payment link URI must be a string");
  }
  if (uri.length === 0 || uri.length > MAX_URI_LEN) {
    throw new Error(`Payment link URI length must be in 1..=${MAX_URI_LEN}`);
  }
  if (!isAscii(uri)) {
    throw new Error("Payment link URI must be pure ASCII");
  }
  for (let i = 0; i < uri.length; i++) {
    const c = uri.charCodeAt(i);
    if (c <= 0x20 || c === 0x7f) {
      throw new Error("Payment link URI must not contain whitespace or control characters");
    }
  }
  if (!uri.startsWith(DRAFT_SCHEME_PREFIX)) {
    throw new Error(`Payment link must start with "${DRAFT_SCHEME_PREFIX}"`);
  }

  const query = uri.slice(DRAFT_SCHEME_PREFIX.length);
  if (!query || query.includes("?") || query.includes("#")) {
    throw new Error("Payment link query must be non-empty and must not contain '?' or '#'");
  }

  const csMarkerIdx = uri.lastIndexOf("&cs=");
  if (csMarkerIdx === -1) {
    throw new Error("Payment link missing trailing &cs= checksum");
  }
  const withoutCs = uri.slice(0, csMarkerIdx);
  const csHex = uri.slice(csMarkerIdx + 4);
  if (!isCanonicalLowerHex(csHex, 4)) {
    throw new Error("Invalid cs checksum format (expected 8 lowercase hex chars)");
  }
  const expectedCs = computeCommerceLinkChecksum(withoutCs);
  if (!constantTimeEqual(csHex, expectedCs)) {
    throw new Error("Payment link checksum mismatch");
  }

  const pairs = query.split("&");
  const parsed = Object.create(null);
  let lastRank = -1;
  let lastKey = "";

  for (const pair of pairs) {
    const eqIdx = pair.indexOf("=");
    if (eqIdx <= 0) {
      throw new Error(`Malformed query parameter: "${pair}"`);
    }
    const key = pair.slice(0, eqIdx);
    const val = pair.slice(eqIdx + 1);
    if (!val || val.includes("=")) {
      throw new Error(`Invalid parameter value for key "${key}"`);
    }
    if (Object.prototype.hasOwnProperty.call(parsed, key)) {
      throw new Error(`Duplicate query key rejected: "${key}"`);
    }
    if (!Object.prototype.hasOwnProperty.call(PARAM_RANKS, key)) {
      throw new Error(`Unknown or forbidden query key rejected: "${key}"`);
    }
    const rank = PARAM_RANKS[key];
    if (rank <= lastRank) {
      throw new Error(`Non-canonical parameter order: "${key}" after "${lastKey}"`);
    }
    lastRank = rank;
    lastKey = key;
    parsed[key] = val;
  }

  if (lastKey !== "cs") {
    throw new Error("cs must be the final query parameter");
  }
  for (const req of REQUIRED_PARAMS) {
    if (!Object.prototype.hasOwnProperty.call(parsed, req)) {
      throw new Error(`Missing required query parameter: "${req}"`);
    }
  }

  const pk = parsed.pk;
  if (!isValidDraftPubkey(pk)) {
    throw new Error("Invalid pk parameter");
  }
  const asset = parsed.asset;
  if (!isValidUriToken(asset, 32)) {
    throw new Error("Invalid asset parameter");
  }
  if (detectRetiredPrefix(asset)) {
    throw new Error(`Retired prefix forbidden in asset: ${asset}`);
  }
  const amt = parseExactBigInt(parsed.amt, {
    min: MIN_ATOMIC,
    max: MAX_ATOMIC,
    name: "amt",
  });
  const net = parsed.net;
  if (!VALID_NETWORKS.includes(net)) {
    throw new Error(`Unsupported network: ${net}`);
  }
  if (options.expectedNetwork !== undefined) {
    if (!VALID_NETWORKS.includes(options.expectedNetwork)) {
      throw new Error(`Invalid expectedNetwork: ${options.expectedNetwork}`);
    }
    if (net !== options.expectedNetwork) {
      throw new Error(
        `Cross-network mismatch: link is for "${net}", expected "${options.expectedNetwork}"`,
      );
    }
  }

  const rails = parsed.rails.split(",");
  if (rails.length < 1 || rails.length > MAX_RAILS) {
    throw new Error(`rails count must be in 1..=${MAX_RAILS}`);
  }
  const seenRails = new Set();
  for (const r of rails) {
    if (!isValidUriToken(r, 32)) {
      throw new Error(`Invalid rail token: ${r}`);
    }
    if (detectRetiredPrefix(r)) {
      throw new Error(`Retired prefix forbidden in rail: ${r}`);
    }
    if (seenRails.has(r)) {
      throw new Error(`Duplicate rail token: ${r}`);
    }
    seenRails.add(r);
  }

  const exp = parseExactBigInt(parsed.exp, {
    min: 1n,
    max: MAX_U64,
    name: "exp",
  });
  if (options.nowUnix !== undefined) {
    const now = parseExactBigInt(options.nowUnix, {
      min: 0n,
      max: MAX_U64,
      name: "nowUnix",
    });
    if (exp <= now) {
      throw new Error(`Payment link expired: exp=${exp} <= nowUnix=${now}`);
    }
  }

  let dest = null;
  if (parsed.dest !== undefined) {
    validateDestinationForNetwork(parsed.dest, net);
    dest = parsed.dest;
  }

  let onion = null;
  if (parsed.onion !== undefined) {
    if (!isValidV3OnionEndpoint(parsed.onion)) {
      throw new Error(`Invalid onion endpoint: ${parsed.onion}`);
    }
    onion = parsed.onion;
  }

  let memo = null;
  if (parsed.memo !== undefined) {
    const decodedMemo = decodeStrictUriComponent(parsed.memo);
    if (decodedMemo.length === 0) {
      throw new Error("memo must not be empty");
    }
    if (new TextEncoder().encode(decodedMemo).length > MAX_MEMO_BYTES) {
      throw new Error(`memo exceeds ${MAX_MEMO_BYTES} UTF-8 bytes`);
    }
    if (detectRetiredPrefix(decodedMemo)) {
      throw new Error("Retired prefix forbidden in memo");
    }
    const canonicalEncodedMemo = isCanonicalLowerHex(decodedMemo, 32)
      ? decodedMemo
      : encodeStrictUriComponent(decodedMemo);
    if (canonicalEncodedMemo !== parsed.memo) {
      throw new Error("Non-canonical URL encoding in memo parameter");
    }
    memo = decodedMemo;
  }

  // Canonical round-trip check
  const rebuilt = buildPaymentLink({
    pk,
    asset,
    amt,
    net,
    rails,
    exp,
    ...(dest !== null ? { dest } : {}),
    ...(onion !== null ? { onion } : {}),
    ...(memo !== null ? { memo } : {}),
  });
  if (rebuilt !== uri) {
    throw new Error("Payment link is not in canonical form");
  }

  return {
    scheme: "mastercoin-draft",
    pk,
    isDraftPlaceholderPk: pk === DEFAULT_DRAFT_PK,
    asset,
    amt,
    net,
    rails,
    exp,
    dest,
    onion,
    memo,
    cs: csHex,
    canonicalUri: rebuilt,
  };
}

/**
 * Validate a `mastercoin-draft://pay?` URI without throwing.
 * @param {string} uri
 * @param {{ expectedNetwork?: "mainnet" | "signet" | "regtest", nowUnix?: bigint | number | string }} [options]
 * @returns {{ valid: true, parsed: ReturnType<typeof parsePaymentLink> } | { valid: false, error: string }}
 */
export function validatePaymentLink(uri, options = {}) {
  try {
    const parsed = parsePaymentLink(uri, options);
    return { valid: true, parsed };
  } catch (err) {
    return { valid: false, error: err instanceof Error ? err.message : String(err) };
  }
}
