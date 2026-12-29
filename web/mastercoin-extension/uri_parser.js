/**
 * Zero-dependency Mastercoin / BIP-21 payment URI parser for the browser
 * extension (`mastercoin:` and `bitcoin:` schemes).
 *
 * Security invariants:
 * - BigInt-exact 8-decimal willet arithmetic (`1..=u64::MAX`, zero float drift).
 * - Rejects duplicate query keys (parameter pollution), unknown `req-*` BIP-21
 *   critical keys, authority `//` prefixes, control characters, and oversized fields.
 * - Rejects mainnet & testnet Exodus addresses (`omnicored` skips Exodus when
 *   resolving Class C recipient outputs).
 * - Enforces optional `expectedNetwork` (`mainnet`/`testnet`/`signet`/`regtest`)
 *   against address prefix and rejects mixed-case Bech32/Bech32m.
 */

import {
  bytesToHex,
  ctEqualStrings,
  hexToBytes,
  sha256,
  sha256Hex,
  validateCompressedPubkeyHex,
  verifyEcdsaDer,
} from "./crypto_secp256k1.js";

export const MAINNET_EXODUS_ADDRESS = "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P";
export const TESTNET_EXODUS_ADDRESS = "mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv";
export const MAX_URI_LENGTH = 2048;
export const MAX_TEXT_FIELD_LENGTH = 256;
const MAX_U64 = (1n << 64n) - 1n;
const WILLETS_PER_UNIT = 100000000n;

function assertNoControlChars(str, field) {
  for (let i = 0; i < str.length; i += 1) {
    const code = str.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      throw new Error(`${field} contains forbidden control character`);
    }
  }
}

export function parseExactWillets(raw) {
  if (typeof raw !== "string") {
    throw new Error("Amount must be a decimal string");
  }
  const s = raw.trim();
  if (!/^\d+(?:\.\d{1,8})?$/.test(s)) {
    throw new Error(`Invalid positive 8-decimal amount: ${raw}`);
  }
  const [wholeStr, fracRaw = ""] = s.split(".");
  const total =
    BigInt(wholeStr) * WILLETS_PER_UNIT + BigInt(fracRaw.padEnd(8, "0"));
  if (total <= 0n) {
    throw new Error("Amount must be strictly greater than zero");
  }
  if (total > MAX_U64) {
    throw new Error("Amount exceeds u64::MAX atomic units");
  }
  return total;
}

function inferAddressNetwork(addr) {
  const lower = addr.toLowerCase();
  if (lower.startsWith("bc1q") || lower.startsWith("bc1p")) {
    if (addr !== lower && addr !== addr.toUpperCase()) {
      throw new Error("Mixed-case Bech32/Bech32m address rejected");
    }
    if (addr.length < 42 || addr.length > 90) {
      throw new Error("Invalid mainnet Bech32 address length");
    }
    return "mainnet";
  }
  if (lower.startsWith("tb1q") || lower.startsWith("tb1p")) {
    if (addr !== lower && addr !== addr.toUpperCase()) {
      throw new Error("Mixed-case Bech32/Bech32m address rejected");
    }
    if (addr.length < 42 || addr.length > 90) {
      throw new Error("Invalid testnet/signet Bech32 address length");
    }
    return "testnet_or_signet";
  }
  if (lower.startsWith("bcrt1q") || lower.startsWith("bcrt1p")) {
    if (addr !== lower && addr !== addr.toUpperCase()) {
      throw new Error("Mixed-case Bech32/Bech32m address rejected");
    }
    if (addr.length < 44 || addr.length > 90) {
      throw new Error("Invalid regtest Bech32 address length");
    }
    return "regtest";
  }
  if (/^[13][1-9A-HJ-NP-Za-km-z]{25,34}$/.test(addr)) {
    return "mainnet";
  }
  if (/^[mn2][1-9A-HJ-NP-Za-km-z]{25,34}$/.test(addr)) {
    return "testnet_or_signet";
  }
  throw new Error(`Unsupported or malformed Bitcoin/Mastercoin address: ${addr}`);
}

export function parseMastercoinUri(rawUri, opts = {}) {
  if (typeof rawUri !== "string" || rawUri.length === 0 || rawUri.length > MAX_URI_LENGTH) {
    throw new Error("URI is empty or exceeds 2048-byte limit");
  }
  assertNoControlChars(rawUri, "URI");
  const trimmed = rawUri.trim();
  const colonIdx = trimmed.indexOf(":");
  if (colonIdx <= 0) {
    throw new Error("Missing URI scheme");
  }
  const scheme = trimmed.slice(0, colonIdx).toLowerCase();
  if (scheme !== "mastercoin" && scheme !== "bitcoin") {
    throw new Error(`Unsupported URI scheme: ${scheme}`);
  }
  const rest = trimmed.slice(colonIdx + 1);
  if (rest.startsWith("//")) {
    throw new Error("Authority prefix (//) is forbidden in payment URIs");
  }

  const qIdx = rest.indexOf("?");
  const address = (qIdx === -1 ? rest : rest.slice(0, qIdx)).trim();
  const rawQuery = qIdx === -1 ? "" : rest.slice(qIdx + 1);

  if (!address) {
    throw new Error("Missing recipient address in URI");
  }
  if (address === MAINNET_EXODUS_ADDRESS || address === TESTNET_EXODUS_ADDRESS) {
    throw new Error("Exodus address cannot be used as a Class C payment recipient");
  }
  const inferredNetwork = inferAddressNetwork(address);

  if (opts.expectedNetwork) {
    const exp = String(opts.expectedNetwork).toLowerCase();
    const ok =
      (exp === "mainnet" && inferredNetwork === "mainnet") ||
      ((exp === "testnet" || exp === "signet") && inferredNetwork === "testnet_or_signet") ||
      (exp === "regtest" && (inferredNetwork === "regtest" || inferredNetwork === "testnet_or_signet"));
    if (!ok) {
      throw new Error(
        `Address network (${inferredNetwork}) mismatches expected wallet network (${exp})`
      );
    }
  }

  const seenKeys = new Set();
  let propertyId = null;
  let amountAtomic = null;
  let label = null;
  let message = null;

  if (rawQuery.length > 0) {
    for (const pair of rawQuery.split("&")) {
      if (!pair) {
        throw new Error("Empty query segment in URI");
      }
      const eqIdx = pair.indexOf("=");
      if (eqIdx <= 0) {
        throw new Error(`Malformed query parameter: ${pair}`);
      }
      const key = decodeURIComponent(pair.slice(0, eqIdx).replace(/\+/g, " "));
      const val = decodeURIComponent(pair.slice(eqIdx + 1).replace(/\+/g, " "));
      assertNoControlChars(key, "query key");
      assertNoControlChars(val, "query value");

      const keyLower = key.toLowerCase();
      if (seenKeys.has(keyLower)) {
        throw new Error(`Duplicate query parameter rejected: ${key}`);
      }
      seenKeys.add(keyLower);

      if (keyLower.startsWith("req-")) {
        throw new Error(`Unsupported required BIP-21 parameter: ${key}`);
      }

      if (keyLower === "property") {
        if (!/^\d+$/.test(val)) {
          throw new Error(`Invalid property ID: ${val}`);
        }
        const pidBig = BigInt(val);
        if (pidBig < 1n || pidBig > 0xffffffffn) {
          throw new Error(`property ID out of u32 range: ${val}`);
        }
        propertyId = Number(pidBig);
      } else if (keyLower === "amount") {
        amountAtomic = parseExactWillets(val).toString();
      } else if (keyLower === "label") {
        if (val.length > MAX_TEXT_FIELD_LENGTH) {
          throw new Error("label exceeds 256 characters");
        }
        label = val;
      } else if (keyLower === "message") {
        if (val.length > MAX_TEXT_FIELD_LENGTH) {
          throw new Error("message exceeds 256 characters");
        }
        message = val;
      }
    }
  }

  return {
    scheme,
    address,
    inferred_network: inferredNetwork,
    property_id: propertyId,
    amount_atomic: amountAtomic,
    label,
    message,
  };
}

// ---------------------------------------------------------------------------
// Freebay / Mastercoin Signed P2P Commerce Links (issue #806, PR #986):
// Canonical `mastercoin://pay?...` and `mastercoin://escrow?...` URIs matching
// `rust/crates/mastercoin-escrow/src/commerce_link.rs` verbatim.
//
// Security invariants:
// - Wire format: pk, asset, amt, net, rails, exp, [onion], [memo],
//   [arb, to, fee], sig, cs (canonical order, exact round-trip).
// - Checksum: SHA256("Mastercoin:CommerceLinkCS:v1\0" || uri_before_cs)[0..4],
//   verified in constant time.
// - Signature: strict BIP-66 + BIP-62 low-S DER secp256k1 ECDSA verified over
//   SHA256("Mastercoin:CommerceLink:v1\0" || canonical_fields).
// - Expiry: 1 <= exp <= 4102444800 (2100-01-01) and nowUnix <= exp.
// - Pubkeys (pk, arb, adaptor_point): 33-byte compressed secp256k1 points on
//   curve; self-arbitration (arb === pk) rejected.
// - Onion: strictly 56-char lowercase base32 Tor v3 `.onion:port` (1..=65535).
// - Amounts: BigInt exact 1..=MAX_I64 with amount + protectionFee <= MAX_I64.
// - Escrow terms: timeout_blocks 6..=100800, arbiter_fee_bps 0..=1000 (<=10%).
// - Object form: direct allowlisted field validation (zero query-string
//   concatenation), rejects `trusted`, rejects unknown keys, rejects
//   conflicting aliases, rejects cross-kind fields fail-closed.
// ---------------------------------------------------------------------------

export const MAX_URI_LEN = 2048;
export const MAX_I64 = 9223372036854775807n;
export const MAX_EXPIRY_UNIX = 4102444800n; // 2100-01-01T00:00:00Z
export const ESCROW_TIMEOUT_MIN_BLOCKS = 6;
export const ESCROW_TIMEOUT_MAX_BLOCKS = 100800;
export const MAX_ARBITER_FEE_BPS = 1000; // 10% cap
export const MAX_ACCEPTED_RAILS = 16;
export const MAX_TOKEN_LEN = 32;
export const VALID_NETWORKS = Object.freeze(["mainnet", "signet", "regtest"]);
export const HIGH_TICKET_ATOMIC = 100000000000n; // 1,000 units at 1e8 atomic/unit
export const BUYER_PROTECTION_FEE_BPS = 50; // +0.5%
export const UNDO_WINDOW_MINUTES = 45;
export const COMMERCE_LINK_DOMAIN = "Mastercoin:CommerceLink:v1\0";
export const COMMERCE_URI_CS_DOMAIN = "Mastercoin:CommerceLinkCS:v1\0";
export const PENDING_CHECKOUT_DIGEST_DOMAIN = "Mastercoin:PendingCheckoutDigest:v1\0";

const ASCII_ENCODER = new TextEncoder();

class ByteWriter {
  constructor() {
    this.chunks = [];
    this.totalLen = 0;
  }
  pushBytes(u8) {
    this.chunks.push(u8);
    this.totalLen += u8.length;
  }
  pushAscii(str) {
    this.pushBytes(ASCII_ENCODER.encode(str));
  }
  pushU8(v) {
    this.pushBytes(new Uint8Array([v & 0xff]));
  }
  pushU16BE(v) {
    const b = new Uint8Array(2);
    new DataView(b.buffer).setUint16(0, v, false);
    this.pushBytes(b);
  }
  pushU32BE(v) {
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, v, false);
    this.pushBytes(b);
  }
  pushU64BE(v) {
    const b = new Uint8Array(8);
    new DataView(b.buffer).setBigUint64(0, BigInt(v), false);
    this.pushBytes(b);
  }
  pushU128BE(v) {
    const big = BigInt(v);
    const b = new Uint8Array(16);
    const view = new DataView(b.buffer);
    view.setBigUint64(0, big >> 64n, false);
    view.setBigUint64(8, big & 0xffffffffffffffffn, false);
    this.pushBytes(b);
  }
  toUint8Array() {
    const out = new Uint8Array(this.totalLen);
    let offset = 0;
    for (const c of this.chunks) {
      out.set(c, offset);
      offset += c.length;
    }
    return out;
  }
}

export function isValidToken(s, maxLen = MAX_TOKEN_LEN) {
  return (
    typeof s === "string" &&
    s.length > 0 &&
    s.length <= maxLen &&
    /^[A-Za-z0-9._:-]+$/.test(s)
  );
}

export function parseCanonicalDecimalInt(raw, field, min = 1n, max = MAX_I64) {
  if (typeof raw !== "string" || !/^(0|[1-9][0-9]*)$/.test(raw)) {
    throw new Error(`${field} must be a canonical decimal integer: ${String(raw)}`);
  }
  const value = BigInt(raw);
  if (value < min || value > max) {
    throw new Error(`${field} out of range ${min}..=${max}: ${raw}`);
  }
  return value;
}

function parseCanonicalDecimalOrSafeInt(raw, field, min, max) {
  if (typeof raw === "number") {
    if (!Number.isSafeInteger(raw) || raw < 0) {
      throw new Error(`${field} must be a non-negative safe integer`);
    }
    const big = BigInt(raw);
    if (big < min || big > max) {
      throw new Error(`${field} out of range ${min}..=${max}: ${raw}`);
    }
    return big;
  }
  return parseCanonicalDecimalInt(raw, field, min, max);
}

export function parseCanonicalHex(raw, field, { minChars = 2, maxChars = 512 } = {}) {
  if (
    typeof raw !== "string" ||
    raw.length < minChars ||
    raw.length > maxChars ||
    raw.length % 2 !== 0 ||
    !/^[0-9a-f]+$/.test(raw)
  ) {
    throw new Error(`${field} must be canonical lowercase hex`);
  }
  return raw;
}

/**
 * Strictly validate a Tor v3 `.onion:port` endpoint matching `is_valid_v3_onion_ep`
 * in `commerce_link.rs`: 56-char lowercase base32 onion stem + required canonical
 * port `1..=65535` (no leading zeros, rejects v2 16-char `.onion` and portless hosts).
 */
export function validateOnionEndpoint(raw, field = "onion") {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > 300) {
    throw new Error(`${field} must be a 56-char Tor v3 .onion:port string`);
  }
  const colonIdx = raw.lastIndexOf(":");
  if (colonIdx <= 0) {
    throw new Error(`${field} must include an explicit :port (Tor v3 .onion:port)`);
  }
  const host = raw.slice(0, colonIdx);
  const portStr = raw.slice(colonIdx + 1);
  const port = Number(parseCanonicalDecimalInt(portStr, `${field} port`, 1n, 65535n));
  if (!host.endsWith(".onion")) {
    throw new Error(`${field} host must end with .onion`);
  }
  const stem = host.slice(0, -".onion".length);
  if (stem.length !== 56 || !/^[a-z2-7]{56}$/.test(stem)) {
    throw new Error(`${field} must be a valid 56-char lowercase base32 Tor v3 .onion address`);
  }
  return { host, port, canonical: `${host}:${port}` };
}

export function computeBuyerProtectionFee(amountAtomic) {
  const amount = typeof amountAtomic === "bigint" ? amountAtomic : BigInt(amountAtomic);
  if (amount < 1n || amount > MAX_I64) {
    throw new Error("amount out of i64 range");
  }
  // +0.5% exact integer floor: amount * 50 / 10000.
  const fee = (amount * BigInt(BUYER_PROTECTION_FEE_BPS)) / 10000n;
  if (amount + fee > MAX_I64) {
    throw new Error("amount + buyer protection fee exceeds MAX_I64");
  }
  return fee;
}

export function freebayTrustStrip({ trusted = false, amountAtomic = 1n, adaptorPoint = null } = {}) {
  const amount = typeof amountAtomic === "bigint" ? amountAtomic : BigInt(amountAtomic);
  if (amount < 1n || amount > MAX_I64) {
    throw new Error("amount out of i64 range");
  }
  const protectionFee = computeBuyerProtectionFee(amount);
  const highTicket = amount >= HIGH_TICKET_ATOMIC;
  const direct = Boolean(trusted) && !highTicket;
  const effectiveFee = direct ? 0n : protectionFee;
  return {
    mode: direct ? "direct" : "protection",
    direct,
    label: direct
      ? "Pay Direct · 0% Fee"
      : "Add Buyer Protection · +0.5% · 7d Auto-Refund",
    fee_bps: direct ? 0 : BUYER_PROTECTION_FEE_BPS,
    fee_atomic: effectiveFee.toString(),
    protection_fee_atomic: protectionFee.toString(),
    total_atomic: (amount + effectiveFee).toString(),
    buyer_protection_available: !direct,
    auto_refund_days: direct ? 0 : 7,
    high_ticket: highTicket,
    adaptor_badge: adaptorPoint
      ? "0%-Escrow Atomic Digital Adaptor T = t·G"
      : null,
    gas_label: "Pay in Anything · $0.00 BTC Sponsored Gas",
    undo_label: "Pending · Final in 45 min",
    undo_window_minutes: UNDO_WINDOW_MINUTES,
  };
}

/**
 * Compute the 4-byte URI checksum matching `CommercePaymentLink::uri_checksum`
 * in `rust/crates/mastercoin-escrow/src/commerce_link.rs`.
 */
export function computeCommerceUriChecksum(payloadWithoutCs) {
  const w = new ByteWriter();
  w.pushAscii(COMMERCE_URI_CS_DOMAIN);
  w.pushAscii(payloadWithoutCs);
  const digest = sha256(w.toUint8Array());
  return bytesToHex(digest.subarray(0, 4));
}

/**
 * Compute the 32-byte domain-separated signing digest matching
 * `CommercePaymentLink::signing_digest` in `commerce_link.rs` byte-for-byte.
 */
export function computeCommerceLinkSigningDigest(fields) {
  const w = new ByteWriter();
  w.pushAscii(COMMERCE_LINK_DOMAIN);
  w.pushU8(fields.kind === "escrow" ? 2 : 1);
  w.pushBytes(hexToBytes(fields.pk));
  w.pushU16BE(fields.asset.length);
  w.pushAscii(fields.asset);
  w.pushU128BE(BigInt(fields.amt));
  w.pushU16BE(fields.net.length);
  w.pushAscii(fields.net);
  w.pushU16BE(fields.rails.length);
  for (const r of fields.rails) {
    w.pushU16BE(r.length);
    w.pushAscii(r);
  }
  if (fields.onion !== null && fields.onion !== undefined) {
    w.pushU8(1);
    w.pushU16BE(fields.onion.length);
    w.pushAscii(fields.onion);
  } else {
    w.pushU8(0);
  }
  if (fields.memo !== null && fields.memo !== undefined) {
    w.pushU8(1);
    w.pushBytes(hexToBytes(fields.memo));
  } else {
    w.pushU8(0);
  }
  w.pushU64BE(BigInt(fields.exp));
  if (fields.kind === "escrow") {
    w.pushU8(1);
    w.pushBytes(hexToBytes(fields.arb));
    w.pushU32BE(Number(fields.to));
    w.pushU16BE(Number(fields.fee));
  } else {
    w.pushU8(0);
  }
  return sha256(w.toUint8Array());
}

/**
 * Encode validated commerce-link fields into the exact canonical URI produced
 * by `CommercePaymentLink::to_uri()`.
 */
export function encodeFreebayUri(fields) {
  const prefix = fields.kind === "escrow" ? "mastercoin://escrow?" : "mastercoin://pay?";
  let body =
    `${prefix}pk=${fields.pk}&asset=${fields.asset}&amt=${fields.amt}` +
    `&net=${fields.net}&rails=${fields.rails.join(",")}&exp=${fields.exp}`;
  if (fields.onion !== null && fields.onion !== undefined) {
    body += `&onion=${fields.onion}`;
  }
  if (fields.memo !== null && fields.memo !== undefined) {
    body += `&memo=${fields.memo}`;
  }
  if (fields.kind === "escrow") {
    body += `&arb=${fields.arb}&to=${fields.to}&fee=${fields.fee}`;
  }
  body += `&sig=${fields.sig}`;
  const cs = computeCommerceUriChecksum(body);
  return `${body}&cs=${cs}`;
}

/**
 * Compute an injective, domain-separated SHA-256 digest over all canonical
 * fields of a validated checkout for TOCTOU binding between queue and approval.
 */
export function computeCheckoutDigest(checkout) {
  const w = new ByteWriter();
  w.pushAscii(PENDING_CHECKOUT_DIGEST_DOMAIN);
  w.pushU8(checkout.kind === "escrow" ? 2 : 1);
  w.pushBytes(hexToBytes(checkout.pk));
  w.pushU32BE(checkout.asset.length);
  w.pushAscii(checkout.asset);
  w.pushU128BE(BigInt(checkout.amt));
  w.pushU32BE(checkout.net.length);
  w.pushAscii(checkout.net);
  w.pushU32BE(checkout.rails.length);
  for (const r of checkout.rails) {
    w.pushU32BE(r.length);
    w.pushAscii(r);
  }
  w.pushU64BE(BigInt(checkout.exp));
  if (checkout.onion !== null && checkout.onion !== undefined) {
    w.pushU8(1);
    w.pushU32BE(checkout.onion.length);
    w.pushAscii(checkout.onion);
  } else {
    w.pushU8(0);
  }
  if (checkout.memo !== null && checkout.memo !== undefined) {
    w.pushU8(1);
    w.pushBytes(hexToBytes(checkout.memo));
  } else {
    w.pushU8(0);
  }
  if (checkout.kind === "escrow") {
    w.pushU8(1);
    w.pushBytes(hexToBytes(checkout.arb));
    w.pushU32BE(Number(checkout.to));
    w.pushU16BE(Number(checkout.fee));
  } else {
    w.pushU8(0);
  }
  const sigBytes = hexToBytes(checkout.sig);
  w.pushU32BE(sigBytes.length);
  w.pushBytes(sigBytes);
  w.pushBytes(hexToBytes(checkout.cs));
  if (checkout.adaptor_point !== null && checkout.adaptor_point !== undefined) {
    w.pushU8(1);
    w.pushBytes(hexToBytes(checkout.adaptor_point));
  } else {
    w.pushU8(0);
  }
  return sha256Hex(w.toUint8Array());
}

function resolveNowUnix(opts) {
  if (opts && opts.nowUnix !== undefined) {
    const v = opts.nowUnix;
    if (typeof v === "bigint") {
      if (v < 0n) throw new Error("nowUnix must be non-negative");
      return v;
    }
    if (typeof v === "number" && Number.isSafeInteger(v) && v >= 0) {
      return BigInt(v);
    }
    throw new Error("nowUnix must be a non-negative safe integer or BigInt");
  }
  return BigInt(Math.floor(Date.now() / 1000));
}

function verifyNormalizedCommerceLink(fields, nowUnix) {
  if (nowUnix > BigInt(fields.exp)) {
    throw new Error(`Commerce link expired (now=${nowUnix} > exp=${fields.exp})`);
  }
  const canonicalUri = encodeFreebayUri(fields);
  const expectedCs = canonicalUri.slice(canonicalUri.lastIndexOf("&cs=") + 4);
  if (!ctEqualStrings(fields.cs, expectedCs)) {
    throw new Error("Commerce URI checksum mismatch (tampered or corrupted)");
  }
  const digest = computeCommerceLinkSigningDigest(fields);
  const sigOk = verifyEcdsaDer(hexToBytes(fields.pk), digest, hexToBytes(fields.sig));
  if (!sigOk) {
    throw new Error("Commerce link secp256k1 ECDSA signature invalid");
  }
  return canonicalUri;
}

const PARAM_RANK = Object.freeze({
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

export function parseFreebayUri(rawUri, opts = {}) {
  if (typeof rawUri !== "string" || rawUri.length === 0 || rawUri.length > MAX_URI_LEN) {
    throw new Error(`Commerce URI is empty or exceeds ${MAX_URI_LEN}-byte limit`);
  }
  for (let i = 0; i < rawUri.length; i += 1) {
    const c = rawUri.charCodeAt(i);
    if (c <= 0x20 || c >= 0x7f) {
      throw new Error("Commerce URI must be printable ASCII with no whitespace");
    }
  }
  let kind;
  let query;
  if (rawUri.startsWith("mastercoin://pay?")) {
    kind = "pay";
    query = rawUri.slice("mastercoin://pay?".length);
  } else if (rawUri.startsWith("mastercoin://escrow?")) {
    kind = "escrow";
    query = rawUri.slice("mastercoin://escrow?".length);
  } else {
    throw new Error("URI must start with mastercoin://pay? or mastercoin://escrow?");
  }

  const csSplitIdx = rawUri.lastIndexOf("&cs=");
  if (csSplitIdx === -1) {
    throw new Error("Missing trailing &cs= checksum");
  }
  const withoutCs = rawUri.slice(0, csSplitIdx);
  const csRaw = rawUri.slice(csSplitIdx + 4);
  const csHex = parseCanonicalHex(csRaw, "cs", { minChars: 8, maxChars: 8 });
  const expectedCs = computeCommerceUriChecksum(withoutCs);
  if (!ctEqualStrings(csHex, expectedCs)) {
    throw new Error("Commerce URI checksum mismatch (tampered or corrupted)");
  }

  const fields = Object.create(null);
  let lastRank = -1;
  let lastKey = null;
  for (const pair of query.split("&")) {
    const eqIdx = pair.indexOf("=");
    if (eqIdx <= 0) {
      throw new Error(`Malformed query parameter: ${pair}`);
    }
    const k = pair.slice(0, eqIdx);
    const v = pair.slice(eqIdx + 1);
    if (v.length === 0 || v.includes("=")) {
      throw new Error(`Malformed value in commerce URI param '${k}'`);
    }
    if (Object.hasOwn(fields, k)) {
      throw new Error(`Duplicate commerce URI param '${k}'`);
    }
    if (!Object.hasOwn(PARAM_RANK, k)) {
      throw new Error(`Unknown commerce URI param '${k}'`);
    }
    const rank = PARAM_RANK[k];
    if (rank <= lastRank) {
      throw new Error("Commerce URI params are not in canonical order");
    }
    lastRank = rank;
    lastKey = k;
    fields[k] = v;
  }
  if (lastKey !== "cs") {
    throw new Error("Commerce URI checksum param 'cs' must be last");
  }

  if (!fields.pk) throw new Error("Missing pk");
  if (!fields.asset) throw new Error("Missing asset");
  if (!fields.amt) throw new Error("Missing amt");
  if (!fields.net) throw new Error("Missing net");
  if (!fields.rails) throw new Error("Missing rails");
  if (!fields.exp) throw new Error("Missing exp");
  if (!fields.sig) throw new Error("Missing sig");

  const pk = validateCompressedPubkeyHex(fields.pk, "pk");
  if (!isValidToken(fields.asset, MAX_TOKEN_LEN)) {
    throw new Error("Invalid settle_asset");
  }
  const amtBig = parseCanonicalDecimalInt(fields.amt, "amt", 1n, MAX_I64);
  // Enforce that adding buyer protection fee (+0.5%) cannot overflow MAX_I64.
  computeBuyerProtectionFee(amtBig);

  if (!VALID_NETWORKS.includes(fields.net)) {
    throw new Error(`Unsupported network '${fields.net}'`);
  }

  const rails = [];
  for (const seg of fields.rails.split(",")) {
    if (!isValidToken(seg, MAX_TOKEN_LEN)) {
      throw new Error(`Invalid rail slug '${seg}'`);
    }
    rails.push(seg);
  }
  if (rails.length === 0 || rails.length > MAX_ACCEPTED_RAILS) {
    throw new Error(`accepted_rails must contain 1..=${MAX_ACCEPTED_RAILS} entries`);
  }

  const expBig = parseCanonicalDecimalInt(fields.exp, "exp", 1n, MAX_EXPIRY_UNIX);
  const onion = fields.onion !== undefined ? validateOnionEndpoint(fields.onion, "onion").canonical : null;
  const memo = fields.memo !== undefined
    ? parseCanonicalHex(fields.memo, "memo", { minChars: 64, maxChars: 64 })
    : null;
  const sig = parseCanonicalHex(fields.sig, "sig", { minChars: 16, maxChars: 144 });

  const out = {
    scheme: "mastercoin",
    kind,
    pk,
    asset: fields.asset,
    amt: amtBig.toString(),
    net: fields.net,
    rails,
    exp: Number(expBig),
    onion,
    memo,
    sig,
    cs: csHex,
    adaptor_point: null,
  };

  if (kind === "escrow") {
    if (!fields.arb) throw new Error("Missing arb");
    if (!fields.to) throw new Error("Missing to");
    if (!fields.fee) throw new Error("Missing fee");
    const arb = validateCompressedPubkeyHex(fields.arb, "arb");
    if (arb === pk) {
      throw new Error("Advertised arbiter_pubkey must be distinct from seller_pubkey (self-arbitration)");
    }
    const toBig = parseCanonicalDecimalInt(
      fields.to,
      "to",
      BigInt(ESCROW_TIMEOUT_MIN_BLOCKS),
      BigInt(ESCROW_TIMEOUT_MAX_BLOCKS)
    );
    const feeBig = parseCanonicalDecimalInt(fields.fee, "fee", 0n, BigInt(MAX_ARBITER_FEE_BPS));
    out.arb = arb;
    out.to = Number(toBig);
    out.fee = Number(feeBig);
  } else if (fields.arb !== undefined || fields.to !== undefined || fields.fee !== undefined) {
    throw new Error("Escrow-terms params (arb/to/fee) are not allowed on a mastercoin://pay link");
  }

  const nowUnix = resolveNowUnix(opts);
  const canonicalUri = verifyNormalizedCommerceLink(out, nowUnix);
  if (canonicalUri !== rawUri) {
    throw new Error("Non-canonical commerce URI");
  }
  return out;
}

const CHECKOUT_OBJECT_KEYS = new Set([
  "scheme",
  "kind",
  "pk",
  "seller_pubkey",
  "asset",
  "settle_asset",
  "amt",
  "amount_atomic",
  "net",
  "network",
  "rails",
  "accepted_rails",
  "exp",
  "expires_at_unix",
  "onion",
  "private_onion",
  "memo",
  "memo_hash",
  "arb",
  "arbiter_pubkey",
  "to",
  "timeout_blocks",
  "fee",
  "arbiter_fee_bps",
  "sig",
  "signature",
  "cs",
  "checksum",
  "adaptor_point",
]);

const ESCROW_ONLY_OBJECT_KEYS = [
  "arb",
  "arbiter_pubkey",
  "to",
  "timeout_blocks",
  "fee",
  "arbiter_fee_bps",
];

function resolveFieldWithAlias(obj, canonical, alias) {
  const hasCanonical = Object.hasOwn(obj, canonical) && obj[canonical] !== undefined;
  const hasAlias = Object.hasOwn(obj, alias) && obj[alias] !== undefined;
  if (hasCanonical && hasAlias) {
    throw new Error(`Conflicting alias fields provided: both '${canonical}' and '${alias}'`);
  }
  return hasCanonical ? obj[canonical] : hasAlias ? obj[alias] : undefined;
}

/**
 * Strict schema & cryptographic validation for a Freebay checkout request
 * (canonical URI string, `{ uri }` wrapper, or plain checkout object).
 * Never throws uncaught exceptions — always returns `{ ok: true, value }`
 * or `{ ok: false, error }`.
 */
export function validateFreebayCheckout(input, opts = {}) {
  try {
    if (typeof input === "string") {
      return { ok: true, value: parseFreebayUri(input, opts) };
    }
    if (!input || typeof input !== "object" || Array.isArray(input)) {
      return { ok: false, error: "checkout must be a Freebay URI string or a plain object" };
    }
    const proto = Object.getPrototypeOf(input);
    if (proto !== Object.prototype && proto !== null) {
      return { ok: false, error: "checkout object must be a plain object" };
    }

    const keys = Object.keys(input);
    if (Object.hasOwn(input, "uri")) {
      if (keys.length !== 1 || typeof input.uri !== "string") {
        return { ok: false, error: "URI-form checkout must carry only a string 'uri' field" };
      }
      return { ok: true, value: parseFreebayUri(input.uri, opts) };
    }

    for (const k of keys) {
      if (!CHECKOUT_OBJECT_KEYS.has(k)) {
        return { ok: false, error: `Unknown checkout field rejected: ${k}` };
      }
    }

    if (input.scheme !== undefined && input.scheme !== "mastercoin") {
      return { ok: false, error: `Invalid checkout scheme: ${String(input.scheme)}` };
    }

    const kind = input.kind === undefined ? "pay" : input.kind;
    if (kind !== "pay" && kind !== "escrow") {
      return { ok: false, error: `Invalid checkout kind: ${String(kind)}` };
    }

    // Fail closed on cross-kind fields before any further parsing.
    if (kind === "pay") {
      for (const ek of ESCROW_ONLY_OBJECT_KEYS) {
        if (Object.hasOwn(input, ek) && input[ek] !== undefined) {
          return {
            ok: false,
            error: `Escrow-only field '${ek}' is forbidden on a pay checkout`,
          };
        }
      }
    }

    const rawPk = resolveFieldWithAlias(input, "pk", "seller_pubkey");
    const rawAsset = resolveFieldWithAlias(input, "asset", "settle_asset");
    const rawAmt = resolveFieldWithAlias(input, "amt", "amount_atomic");
    const rawNet = resolveFieldWithAlias(input, "net", "network");
    const rawRails = resolveFieldWithAlias(input, "rails", "accepted_rails");
    const rawExp = resolveFieldWithAlias(input, "exp", "expires_at_unix");
    const rawOnion = resolveFieldWithAlias(input, "onion", "private_onion");
    const rawMemo = resolveFieldWithAlias(input, "memo", "memo_hash");
    const rawSig = resolveFieldWithAlias(input, "sig", "signature");
    const rawCs = resolveFieldWithAlias(input, "cs", "checksum");

    const pk = validateCompressedPubkeyHex(rawPk, "pk");
    if (!isValidToken(rawAsset, MAX_TOKEN_LEN)) {
      throw new Error("Invalid settle_asset");
    }
    const amtBig = parseCanonicalDecimalInt(rawAmt, "amt", 1n, MAX_I64);
    computeBuyerProtectionFee(amtBig);

    if (typeof rawNet !== "string" || !VALID_NETWORKS.includes(rawNet)) {
      throw new Error(`Unsupported network '${String(rawNet)}'`);
    }

    if (!Array.isArray(rawRails) || rawRails.length === 0 || rawRails.length > MAX_ACCEPTED_RAILS) {
      throw new Error(`rails must be an array of 1..=${MAX_ACCEPTED_RAILS} valid tokens`);
    }
    const rails = [];
    for (const r of rawRails) {
      if (!isValidToken(r, MAX_TOKEN_LEN)) {
        throw new Error(`Invalid rail slug '${String(r)}'`);
      }
      rails.push(r);
    }

    const expBig = parseCanonicalDecimalOrSafeInt(rawExp, "exp", 1n, MAX_EXPIRY_UNIX);

    let onion = null;
    if (rawOnion !== undefined && rawOnion !== null) {
      onion = validateOnionEndpoint(rawOnion, "onion").canonical;
    }

    let memo = null;
    if (rawMemo !== undefined && rawMemo !== null) {
      memo = parseCanonicalHex(rawMemo, "memo", { minChars: 64, maxChars: 64 });
    }

    const sig = parseCanonicalHex(rawSig, "sig", { minChars: 16, maxChars: 144 });
    const cs = parseCanonicalHex(rawCs, "cs", { minChars: 8, maxChars: 8 });

    let adaptorPoint = null;
    if (input.adaptor_point !== undefined && input.adaptor_point !== null) {
      adaptorPoint = validateCompressedPubkeyHex(input.adaptor_point, "adaptor_point");
    }

    const normalized = {
      scheme: "mastercoin",
      kind,
      pk,
      asset: rawAsset,
      amt: amtBig.toString(),
      net: rawNet,
      rails,
      exp: Number(expBig),
      onion,
      memo,
      sig,
      cs,
      adaptor_point: adaptorPoint,
    };

    if (kind === "escrow") {
      const rawArb = resolveFieldWithAlias(input, "arb", "arbiter_pubkey");
      const rawTo = resolveFieldWithAlias(input, "to", "timeout_blocks");
      const rawFee = resolveFieldWithAlias(input, "fee", "arbiter_fee_bps");
      const arb = validateCompressedPubkeyHex(rawArb, "arb");
      if (arb === pk) {
        throw new Error("Advertised arbiter_pubkey must be distinct from seller_pubkey (self-arbitration)");
      }
      const toBig = parseCanonicalDecimalOrSafeInt(
        rawTo,
        "to",
        BigInt(ESCROW_TIMEOUT_MIN_BLOCKS),
        BigInt(ESCROW_TIMEOUT_MAX_BLOCKS)
      );
      const feeBig = parseCanonicalDecimalOrSafeInt(rawFee, "fee", 0n, BigInt(MAX_ARBITER_FEE_BPS));
      normalized.arb = arb;
      normalized.to = Number(toBig);
      normalized.fee = Number(feeBig);
    }

    const nowUnix = resolveNowUnix(opts);
    verifyNormalizedCommerceLink(normalized, nowUnix);

    return { ok: true, value: normalized };
  } catch (err) {
    return { ok: false, error: err && err.message ? err.message : String(err) };
  }
}
