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

// ---------------------------------------------------------------------------
// Mastercoin Commerce Stack Integration:
// 1. Canonical Unsigned Merchant Draft Pay URIs (`mastercoin-draft://pay?...`)
// 2. Non-Custodial Subscription Mandates (matching `subscriptions.rs` bounds)
// 3. Offline RFC 9162 SHA-256 (0x00/0x01) Commerce Receipt Verifier
// ---------------------------------------------------------------------------

export const DRAFT_SCHEME_PREFIX = "mastercoin-draft://pay?";
export const DEFAULT_DRAFT_PK = "00".repeat(33);
export const RETIRED_PREFIXES = Object.freeze([
  "mscp1",
  "tmscp1",
  "smscp1",
  "rmscp1",
  "mscq1",
  "mscpool1",
]);
export const PENDING_DRAFT_DIGEST_DOMAIN = "Mastercoin:PendingDraftCheckoutDigest:v1\0";
export const PENDING_MANDATE_DIGEST_DOMAIN = "Mastercoin:PendingSubscriptionMandateDigest:v1\0";

export const MIN_SUBSCRIPTION_PERIOD_SECONDS = 60;
export const MAX_SUBSCRIPTION_PERIOD_SECONDS = 31_536_000;
export const MAX_SUBSCRIPTION_LABEL_BYTES = 80;
export const MAX_SUBSCRIPTION_RENEWALS = 4_096;
export const MAX_WITNESS_PREFIX_ENTRIES = 50_000;
export const LEAF_CHAIN_HASH_LABEL = "msc-chain-hash-v1\n";

const UTF8_DECODER_FATAL = new TextDecoder("utf-8", { fatal: true });

export function assertNotRetiredPrefix(value, field = "address") {
  if (typeof value !== "string") return;
  const lower = value.toLowerCase();
  for (const prefix of RETIRED_PREFIXES) {
    if (lower.startsWith(prefix)) {
      throw new Error(`${field} uses retired address prefix '${prefix}' (rejected)`);
    }
  }
}

export function validateCommerceAddress(raw, expectedNetwork = null, field = "recipient") {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > 256) {
    throw new Error(`${field} must be a non-empty address string <= 256 chars`);
  }
  assertNoControlChars(raw, field);
  if (raw !== raw.trim()) {
    throw new Error(`${field} must not contain leading or trailing whitespace`);
  }
  assertNotRetiredPrefix(raw, field);
  if (raw === MAINNET_EXODUS_ADDRESS || raw === TESTNET_EXODUS_ADDRESS) {
    throw new Error(`${field} must not be the Omni ExodusAddress`);
  }

  const lower = raw.toLowerCase();
  let inferredNetwork;
  if (
    lower.startsWith("msc1") ||
    lower.startsWith("smsc1") ||
    lower.startsWith("tmsc1") ||
    lower.startsWith("rmsc1")
  ) {
    if (raw !== lower && raw !== raw.toUpperCase()) {
      throw new Error(`${field} mixed-case unified address rejected`);
    }
    if (raw.length < 42 || raw.length > 256) {
      throw new Error(`${field} invalid unified address length`);
    }
    const sepIdx = lower.indexOf("1");
    const dataPart = lower.slice(sepIdx + 1);
    if (!/^[qpzry9x8gf2tvdw0s3jn54khce6mua7l]+$/.test(dataPart)) {
      throw new Error(`${field} contains invalid Bech32m characters`);
    }
    if (lower.startsWith("msc1")) inferredNetwork = "mainnet";
    else if (lower.startsWith("smsc1")) inferredNetwork = "signet";
    else if (lower.startsWith("tmsc1")) inferredNetwork = "testnet";
    else inferredNetwork = "regtest";
  } else {
    inferredNetwork = inferAddressNetwork(raw);
  }

  if (expectedNetwork) {
    const exp = String(expectedNetwork).toLowerCase();
    const ok =
      (exp === "mainnet" && inferredNetwork === "mainnet") ||
      (exp === "signet" && (inferredNetwork === "signet" || inferredNetwork === "testnet_or_signet")) ||
      (exp === "testnet" && (inferredNetwork === "testnet" || inferredNetwork === "testnet_or_signet")) ||
      (exp === "regtest" && (inferredNetwork === "regtest" || inferredNetwork === "testnet_or_signet"));
    if (!ok) {
      throw new Error(
        `${field} network (${inferredNetwork}) mismatches expected network (${exp})`
      );
    }
  }
  return { address: raw, inferred_network: inferredNetwork };
}

function isRfc3986UnreservedByte(b) {
  return (
    (b >= 0x41 && b <= 0x5a) || // A-Z
    (b >= 0x61 && b <= 0x7a) || // a-z
    (b >= 0x30 && b <= 0x39) || // 0-9
    b === 0x2d || // -
    b === 0x2e || // .
    b === 0x5f || // _
    b === 0x7e // ~
  );
}

/**
 * Strictly encode a UTF-8 string using canonical RFC 3986 percent-encoding
 * (uppercase hex, unreserved characters left unencoded).
 */
export function encodeStrictRfc3986(str) {
  if (typeof str !== "string") {
    throw new Error("RFC 3986 input must be a string");
  }
  const bytes = ASCII_ENCODER.encode(str);
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    const b = bytes[i];
    if (isRfc3986UnreservedByte(b)) {
      out += String.fromCharCode(b);
    } else {
      out += `%${b.toString(16).toUpperCase().padStart(2, "0")}`;
    }
  }
  return out;
}

/**
 * Strictly decode a canonical RFC 3986 percent-encoded ASCII string.
 * Rejects non-unreserved bare chars, lowercase hex escapes, redundant
 * percent-encoding of unreserved characters, malformed UTF-8, and control chars.
 */
export function decodeStrictRfc3986(raw, field, maxUtf8Bytes = MAX_TEXT_FIELD_LENGTH) {
  if (typeof raw !== "string" || raw.length === 0) {
    throw new Error(`${field} must be a non-empty RFC 3986 string`);
  }
  const bytes = [];
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw.charCodeAt(i);
    if (ch === 0x25) {
      // '%'
      if (i + 2 >= raw.length) {
        throw new Error(`${field} contains truncated percent-encoding`);
      }
      const hexPair = raw.slice(i + 1, i + 3);
      if (!/^[0-9A-F]{2}$/.test(hexPair)) {
        throw new Error(`${field} contains non-canonical percent-encoding '%${hexPair}'`);
      }
      const byteVal = parseInt(hexPair, 16);
      if (isRfc3986UnreservedByte(byteVal)) {
        throw new Error(`${field} redundantly percent-encodes unreserved char '%${hexPair}'`);
      }
      bytes.push(byteVal);
      i += 2;
    } else if (isRfc3986UnreservedByte(ch)) {
      bytes.push(ch);
    } else {
      throw new Error(`${field} contains disallowed raw character '${raw[i]}' (must be RFC 3986 percent-encoded)`);
    }
  }
  if (bytes.length === 0 || bytes.length > maxUtf8Bytes) {
    throw new Error(`${field} decoded length ${bytes.length} outside 1..=${maxUtf8Bytes}`);
  }
  let decoded;
  try {
    decoded = UTF8_DECODER_FATAL.decode(new Uint8Array(bytes));
  } catch {
    throw new Error(`${field} contains invalid UTF-8 percent-encoded sequence`);
  }
  assertNoControlChars(decoded, field);
  if (decoded.trim().length === 0) {
    throw new Error(`${field} must contain at least one non-whitespace character`);
  }
  return decoded;
}

const DRAFT_PARAM_RANK = Object.freeze({
  pk: 0,
  asset: 1,
  amt: 2,
  net: 3,
  rails: 4,
  exp: 5,
  onion: 6,
  memo: 7,
  recipient: 8,
  label: 9,
  cs: 10,
});

function validateDraftPubkeyHex(raw, field = "pk") {
  if (raw === DEFAULT_DRAFT_PK) return DEFAULT_DRAFT_PK;
  return validateCompressedPubkeyHex(raw, field);
}

/**
 * Encode validated unsigned draft fields into a canonical `mastercoin-draft://pay?...` URI
 * matching `merchant_bridge.py` and `commerce_link.rs` checksum & parameter order.
 */
export function encodeDraftPayUri(fields) {
  let body =
    `${DRAFT_SCHEME_PREFIX}pk=${fields.pk}&asset=${fields.asset}&amt=${fields.amt}` +
    `&net=${fields.net}&rails=${fields.rails.join(",")}&exp=${fields.exp}`;
  if (fields.onion !== null && fields.onion !== undefined) {
    body += `&onion=${fields.onion}`;
  }
  if (fields.memo !== null && fields.memo !== undefined) {
    body += `&memo=${fields.memo}`;
  }
  if (fields.recipient !== null && fields.recipient !== undefined) {
    body += `&recipient=${fields.recipient}`;
  }
  if (fields.label !== null && fields.label !== undefined) {
    body += `&label=${encodeStrictRfc3986(fields.label)}`;
  }
  const cs = computeCommerceUriChecksum(body);
  return `${body}&cs=${cs}`;
}

/**
 * Strictly parse and validate a canonical `mastercoin-draft://pay?...` unsigned merchant draft URI.
 * Always returns `{ kind: "draft_pay", draft: true, signatureVerified: false, ... }` so unsigned
 * drafts can NEVER be confused with signed `mastercoin://pay?` links.
 */
export function parseDraftPayUri(rawUri, opts = {}) {
  if (typeof rawUri !== "string" || rawUri.length === 0 || rawUri.length > MAX_URI_LEN) {
    throw new Error(`Draft URI is empty or exceeds ${MAX_URI_LEN}-byte limit`);
  }
  for (let i = 0; i < rawUri.length; i += 1) {
    const c = rawUri.charCodeAt(i);
    if (c <= 0x20 || c >= 0x7f) {
      throw new Error("Draft URI must be printable ASCII with no whitespace or control characters");
    }
  }
  if (!rawUri.startsWith(DRAFT_SCHEME_PREFIX)) {
    throw new Error("Draft URI must start with mastercoin-draft://pay?");
  }
  const query = rawUri.slice(DRAFT_SCHEME_PREFIX.length);
  if (query.length === 0 || query.includes("?") || query.includes("#")) {
    throw new Error("Draft URI query must be non-empty and must not contain '?' or '#'");
  }

  const csSplitIdx = rawUri.lastIndexOf("&cs=");
  if (csSplitIdx === -1) {
    throw new Error("Missing trailing &cs= checksum in draft URI");
  }
  const withoutCs = rawUri.slice(0, csSplitIdx);
  const csRaw = rawUri.slice(csSplitIdx + 4);
  const csHex = parseCanonicalHex(csRaw, "cs", { minChars: 8, maxChars: 8 });
  const expectedCs = computeCommerceUriChecksum(withoutCs);
  if (!ctEqualStrings(csHex, expectedCs)) {
    throw new Error("Draft URI checksum mismatch (tampered or corrupted)");
  }

  const fields = Object.create(null);
  let lastRank = -1;
  let lastKey = null;
  for (const pair of query.split("&")) {
    const eqIdx = pair.indexOf("=");
    if (eqIdx <= 0) {
      throw new Error(`Malformed query parameter in draft URI: ${pair}`);
    }
    const k = pair.slice(0, eqIdx);
    const v = pair.slice(eqIdx + 1);
    if (v.length === 0 || v.includes("=")) {
      throw new Error(`Malformed value in draft URI param '${k}'`);
    }
    if (Object.hasOwn(fields, k)) {
      throw new Error(`Duplicate draft URI param '${k}'`);
    }
    if (!Object.hasOwn(DRAFT_PARAM_RANK, k)) {
      throw new Error(`Unknown or disallowed draft URI param '${k}'`);
    }
    const rank = DRAFT_PARAM_RANK[k];
    if (rank <= lastRank) {
      throw new Error("Draft URI params are not in canonical order");
    }
    lastRank = rank;
    lastKey = k;
    fields[k] = v;
  }
  if (lastKey !== "cs") {
    throw new Error("Draft URI checksum param 'cs' must be last");
  }

  if (!fields.pk) throw new Error("Missing pk");
  if (!fields.asset) throw new Error("Missing asset");
  if (!fields.amt) throw new Error("Missing amt");
  if (!fields.net) throw new Error("Missing net");
  if (!fields.rails) throw new Error("Missing rails");
  if (!fields.exp) throw new Error("Missing exp");

  const pk = validateDraftPubkeyHex(fields.pk, "pk");
  if (!isValidToken(fields.asset, MAX_TOKEN_LEN)) {
    throw new Error("Invalid asset token");
  }
  assertNotRetiredPrefix(fields.asset, "asset");
  const amtBig = parseCanonicalDecimalInt(fields.amt, "amt", 1n, MAX_I64);
  if (!VALID_NETWORKS.includes(fields.net)) {
    throw new Error(`Unsupported network '${fields.net}'`);
  }
  if (opts.expectedNetwork) {
    const expNet = String(opts.expectedNetwork).toLowerCase();
    if (fields.net !== expNet) {
      throw new Error(`Draft URI network '${fields.net}' mismatches expected network '${expNet}'`);
    }
  }

  const rails = [];
  for (const seg of fields.rails.split(",")) {
    if (!isValidToken(seg, MAX_TOKEN_LEN)) {
      throw new Error(`Invalid rail slug '${seg}'`);
    }
    rails.push(seg);
  }
  if (rails.length === 0 || rails.length > MAX_ACCEPTED_RAILS) {
    throw new Error(`rails must contain 1..=${MAX_ACCEPTED_RAILS} entries`);
  }

  const expBig = parseCanonicalDecimalInt(fields.exp, "exp", 1n, MAX_EXPIRY_UNIX);
  const expIsPlaceholder = expBig === 1n;
  if (expIsPlaceholder && opts.allowPlaceholderExp === false) {
    throw new Error("Draft URI uses placeholder expiry (exp=1)");
  }
  if (!expIsPlaceholder) {
    const nowUnix = resolveNowUnix(opts);
    if (nowUnix > expBig) {
      throw new Error(`Draft URI expired (now=${nowUnix} > exp=${expBig})`);
    }
  }

  const onion =
    fields.onion !== undefined ? validateOnionEndpoint(fields.onion, "onion").canonical : null;
  const memo =
    fields.memo !== undefined
      ? parseCanonicalHex(fields.memo, "memo", { minChars: 64, maxChars: 64 })
      : null;
  const recipient =
    fields.recipient !== undefined
      ? validateCommerceAddress(fields.recipient, fields.net, "recipient").address
      : null;
  const label =
    fields.label !== undefined
      ? decodeStrictRfc3986(fields.label, "label", MAX_TEXT_FIELD_LENGTH)
      : null;

  const out = {
    scheme: "mastercoin-draft",
    kind: "draft_pay",
    draft: true,
    signatureVerified: false,
    pk,
    pk_is_placeholder: pk === DEFAULT_DRAFT_PK,
    asset: fields.asset,
    amt: amtBig.toString(),
    net: fields.net,
    rails,
    exp: Number(expBig),
    exp_is_placeholder: expIsPlaceholder,
    onion,
    memo,
    recipient,
    label,
    cs: csHex,
    canonical_uri: rawUri,
  };

  if (encodeDraftPayUri(out) !== rawUri) {
    throw new Error("Non-canonical draft URI");
  }
  return out;
}

const DRAFT_OBJECT_KEYS = new Set([
  "scheme",
  "kind",
  "draft",
  "signatureVerified",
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
  "recipient",
  "label",
  "cs",
  "checksum",
  "canonical_uri",
  "pk_is_placeholder",
  "exp_is_placeholder",
]);

/**
 * Strict fail-closed validation for an unsigned merchant draft checkout
 * (canonical `mastercoin-draft://pay?` string, `{ uri }` wrapper, or plain object).
 * Never throws; always returns `{ ok: true, value }` or `{ ok: false, error }`.
 */
export function validateDraftCheckout(input, opts = {}) {
  try {
    if (typeof input === "string") {
      return { ok: true, value: parseDraftPayUri(input, opts) };
    }
    if (!input || typeof input !== "object" || Array.isArray(input)) {
      return { ok: false, error: "draft must be a mastercoin-draft://pay? URI or plain object" };
    }
    const proto = Object.getPrototypeOf(input);
    if (proto !== Object.prototype && proto !== null) {
      return { ok: false, error: "draft object must be a plain object" };
    }

    const keys = Object.keys(input);
    if (Object.hasOwn(input, "uri")) {
      if (keys.length !== 1 || typeof input.uri !== "string") {
        return { ok: false, error: "URI-form draft must carry only a string 'uri' field" };
      }
      return { ok: true, value: parseDraftPayUri(input.uri, opts) };
    }

    for (const k of keys) {
      if (!DRAFT_OBJECT_KEYS.has(k)) {
        return { ok: false, error: `Unknown or disallowed draft field rejected: ${k}` };
      }
    }
    if (input.scheme !== undefined && input.scheme !== "mastercoin-draft") {
      return { ok: false, error: `Invalid draft scheme: ${String(input.scheme)}` };
    }
    if (input.kind !== undefined && input.kind !== "draft_pay") {
      return { ok: false, error: `Invalid draft kind: ${String(input.kind)}` };
    }
    if (input.draft !== undefined && input.draft !== true) {
      return { ok: false, error: "Draft checkout cannot claim draft=false" };
    }
    if (input.signatureVerified !== undefined && input.signatureVerified !== false) {
      return { ok: false, error: "Draft checkout cannot spoof signatureVerified=true" };
    }

    const rawPk = resolveFieldWithAlias(input, "pk", "seller_pubkey");
    const rawAsset = resolveFieldWithAlias(input, "asset", "settle_asset");
    const rawAmt = resolveFieldWithAlias(input, "amt", "amount_atomic");
    const rawNet = resolveFieldWithAlias(input, "net", "network");
    const rawRails = resolveFieldWithAlias(input, "rails", "accepted_rails");
    const rawExp = resolveFieldWithAlias(input, "exp", "expires_at_unix");
    const rawOnion = resolveFieldWithAlias(input, "onion", "private_onion");
    const rawMemo = resolveFieldWithAlias(input, "memo", "memo_hash");
    const rawCs = resolveFieldWithAlias(input, "cs", "checksum");

    const pk = validateDraftPubkeyHex(rawPk === undefined ? DEFAULT_DRAFT_PK : rawPk, "pk");
    if (!isValidToken(rawAsset, MAX_TOKEN_LEN)) {
      throw new Error("Invalid asset token");
    }
    assertNotRetiredPrefix(rawAsset, "asset");
    const amtBig = parseCanonicalDecimalInt(rawAmt, "amt", 1n, MAX_I64);
    if (typeof rawNet !== "string" || !VALID_NETWORKS.includes(rawNet)) {
      throw new Error(`Unsupported network '${String(rawNet)}'`);
    }
    if (opts.expectedNetwork && rawNet !== String(opts.expectedNetwork).toLowerCase()) {
      throw new Error(`Draft network '${rawNet}' mismatches expected network '${opts.expectedNetwork}'`);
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
    const expIsPlaceholder = expBig === 1n;
    if (expIsPlaceholder && opts.allowPlaceholderExp === false) {
      throw new Error("Draft uses placeholder expiry (exp=1)");
    }
    if (!expIsPlaceholder) {
      const nowUnix = resolveNowUnix(opts);
      if (nowUnix > expBig) {
        throw new Error(`Draft expired (now=${nowUnix} > exp=${expBig})`);
      }
    }

    let onion = null;
    if (rawOnion !== undefined && rawOnion !== null) {
      onion = validateOnionEndpoint(rawOnion, "onion").canonical;
    }
    let memo = null;
    if (rawMemo !== undefined && rawMemo !== null) {
      memo = parseCanonicalHex(rawMemo, "memo", { minChars: 64, maxChars: 64 });
    }
    let recipient = null;
    if (input.recipient !== undefined && input.recipient !== null) {
      recipient = validateCommerceAddress(input.recipient, rawNet, "recipient").address;
    }
    let label = null;
    if (input.label !== undefined && input.label !== null) {
      if (typeof input.label !== "string" || input.label.length === 0) {
        throw new Error("label must be a non-empty string");
      }
      const utf8Len = ASCII_ENCODER.encode(input.label).length;
      if (utf8Len > MAX_TEXT_FIELD_LENGTH) {
        throw new Error(`label exceeds ${MAX_TEXT_FIELD_LENGTH} UTF-8 bytes`);
      }
      assertNoControlChars(input.label, "label");
      if (input.label.trim().length === 0) {
        throw new Error("label must contain at least one non-whitespace character");
      }
      label = input.label;
    }

    const draftObj = {
      scheme: "mastercoin-draft",
      kind: "draft_pay",
      draft: true,
      signatureVerified: false,
      pk,
      pk_is_placeholder: pk === DEFAULT_DRAFT_PK,
      asset: rawAsset,
      amt: amtBig.toString(),
      net: rawNet,
      rails,
      exp: Number(expBig),
      exp_is_placeholder: expIsPlaceholder,
      onion,
      memo,
      recipient,
      label,
    };
    const canonicalUri = encodeDraftPayUri(draftObj);
    const expectedCs = canonicalUri.slice(canonicalUri.lastIndexOf("&cs=") + 4);
    if (rawCs !== undefined && rawCs !== null) {
      const csHex = parseCanonicalHex(rawCs, "cs", { minChars: 8, maxChars: 8 });
      if (!ctEqualStrings(csHex, expectedCs)) {
        throw new Error("Draft checksum mismatch");
      }
    }
    if (input.canonical_uri !== undefined && input.canonical_uri !== canonicalUri) {
      throw new Error("canonical_uri does not match canonical draft fields");
    }
    draftObj.cs = expectedCs;
    draftObj.canonical_uri = canonicalUri;
    return { ok: true, value: draftObj };
  } catch (err) {
    return { ok: false, error: err && err.message ? err.message : String(err) };
  }
}

/**
 * Compute an injective, domain-separated SHA-256 digest over all canonical fields
 * of an unsigned draft checkout for TOCTOU binding between queue and approval.
 */
export function computeDraftCheckoutDigest(draft) {
  const w = new ByteWriter();
  w.pushAscii(PENDING_DRAFT_DIGEST_DOMAIN);
  w.pushBytes(hexToBytes(draft.pk));
  w.pushU32BE(draft.asset.length);
  w.pushAscii(draft.asset);
  w.pushU128BE(BigInt(draft.amt));
  w.pushU32BE(draft.net.length);
  w.pushAscii(draft.net);
  w.pushU32BE(draft.rails.length);
  for (const r of draft.rails) {
    w.pushU32BE(r.length);
    w.pushAscii(r);
  }
  w.pushU64BE(BigInt(draft.exp));
  if (draft.onion !== null && draft.onion !== undefined) {
    w.pushU8(1);
    w.pushU32BE(draft.onion.length);
    w.pushAscii(draft.onion);
  } else {
    w.pushU8(0);
  }
  if (draft.memo !== null && draft.memo !== undefined) {
    w.pushU8(1);
    w.pushBytes(hexToBytes(draft.memo));
  } else {
    w.pushU8(0);
  }
  if (draft.recipient !== null && draft.recipient !== undefined) {
    const recBytes = ASCII_ENCODER.encode(draft.recipient);
    w.pushU8(1);
    w.pushU32BE(recBytes.length);
    w.pushBytes(recBytes);
  } else {
    w.pushU8(0);
  }
  if (draft.label !== null && draft.label !== undefined) {
    const lblBytes = ASCII_ENCODER.encode(draft.label);
    w.pushU8(1);
    w.pushU32BE(lblBytes.length);
    w.pushBytes(lblBytes);
  } else {
    w.pushU8(0);
  }
  w.pushBytes(hexToBytes(draft.cs));
  return sha256Hex(w.toUint8Array());
}

// ---------------------------------------------------------------------------
// Non-Custodial Subscription Mandate Validation (matching `subscriptions.rs`)
// ---------------------------------------------------------------------------

const MANDATE_OBJECT_KEYS = new Set([
  "kind",
  "version",
  "mandateId",
  "mandate_id",
  "merchantPubkey",
  "merchant_pubkey",
  "recipient",
  "merchantReceiveAddress",
  "merchant_receive_address",
  "network",
  "net",
  "propertyId",
  "property_id",
  "asset",
  "maxPerPeriodAtomic",
  "max_per_period_atomic",
  "maxLifetimeAtomic",
  "max_lifetime_atomic",
  "worst_case_spend_atomic",
  "periodSeconds",
  "period_seconds",
  "intervalSeconds",
  "interval_seconds",
  "maxRenewals",
  "max_renewals",
  "startUnix",
  "start_unix",
  "expiresAtUnix",
  "expires_at_unix",
  "merchantLabel",
  "merchant_label",
  "protocolFeeBps",
  "protocol_fee_bps",
  "autoApproveUnderCap",
  "auto_approve_under_cap",
]);

function resolveMultiAlias(obj, names) {
  let found = null;
  let foundKey = null;
  for (const name of names) {
    if (Object.hasOwn(obj, name) && obj[name] !== undefined) {
      if (foundKey !== null) {
        throw new Error(`Conflicting alias fields provided: both '${foundKey}' and '${name}'`);
      }
      foundKey = name;
      found = obj[name];
    }
  }
  return found;
}

/**
 * Validate a non-custodial SubscriptionMandate against `subscriptions.rs` bounds:
 * - `protocolFeeBps === 0` (zero-tollman invariant)
 * - Exact `BigInt` per-period & lifetime caps (`1..=MAX_I64`, `lifetime >= perPeriod`)
 * - Valid interval (`60..=31_536_000` seconds) and `maxRenewals` (`1..=4096`)
 * - Non-retired, non-Exodus, network-matched recipient address
 * - Printable UTF-8 `merchantLabel` (`1..=80` bytes, no control chars)
 * Never throws; returns `{ ok: true, value }` or `{ ok: false, error }`.
 */
export function validateSubscriptionMandate(mandate, opts = {}) {
  try {
    if (!mandate || typeof mandate !== "object" || Array.isArray(mandate)) {
      return { ok: false, error: "mandate must be a plain object" };
    }
    const proto = Object.getPrototypeOf(mandate);
    if (proto !== Object.prototype && proto !== null) {
      return { ok: false, error: "mandate must be a plain object" };
    }
    for (const k of Object.keys(mandate)) {
      if (!MANDATE_OBJECT_KEYS.has(k)) {
        return { ok: false, error: `Unknown or disallowed mandate field rejected: ${k}` };
      }
    }
    if (mandate.kind !== undefined && mandate.kind !== "subscription_mandate") {
      throw new Error(`Invalid mandate kind: ${String(mandate.kind)}`);
    }

    const version = mandate.version === undefined ? 1 : mandate.version;
    if (version !== 1) {
      throw new Error(`Unsupported SubscriptionMandate version ${String(version)} (expected 1)`);
    }

    // Zero-tollman invariant: protocolFeeBps MUST be strictly 0.
    const rawFeeBps = resolveMultiAlias(mandate, ["protocolFeeBps", "protocol_fee_bps"]);
    if (rawFeeBps !== null && rawFeeBps !== 0) {
      throw new Error(`Zero-tollman violation: protocolFeeBps must be 0, got ${String(rawFeeBps)}`);
    }

    const rawNet = resolveMultiAlias(mandate, ["network", "net"]);
    if (typeof rawNet !== "string" || !VALID_NETWORKS.includes(rawNet)) {
      throw new Error(`Unsupported mandate network '${String(rawNet)}'`);
    }
    if (opts.expectedNetwork && rawNet !== String(opts.expectedNetwork).toLowerCase()) {
      throw new Error(
        `Mandate network '${rawNet}' mismatches expected network '${opts.expectedNetwork}'`
      );
    }

    const rawRecipient = resolveMultiAlias(mandate, [
      "recipient",
      "merchantReceiveAddress",
      "merchant_receive_address",
    ]);
    const recipient = validateCommerceAddress(rawRecipient, rawNet, "recipient").address;

    const rawPerPeriod = resolveMultiAlias(mandate, [
      "maxPerPeriodAtomic",
      "max_per_period_atomic",
    ]);
    const rawLifetime = resolveMultiAlias(mandate, [
      "maxLifetimeAtomic",
      "max_lifetime_atomic",
    ]);
    const maxPerPeriodBig = parseCanonicalDecimalOrSafeInt(
      rawPerPeriod,
      "maxPerPeriodAtomic",
      1n,
      MAX_I64
    );
    const maxLifetimeBig = parseCanonicalDecimalOrSafeInt(
      rawLifetime,
      "maxLifetimeAtomic",
      1n,
      MAX_I64
    );
    if (maxLifetimeBig < maxPerPeriodBig) {
      throw new Error(
        `maxLifetimeAtomic (${maxLifetimeBig}) must be >= maxPerPeriodAtomic (${maxPerPeriodBig})`
      );
    }

    const rawPeriod = resolveMultiAlias(mandate, [
      "periodSeconds",
      "period_seconds",
      "intervalSeconds",
      "interval_seconds",
    ]);
    const periodBig = parseCanonicalDecimalOrSafeInt(
      rawPeriod,
      "periodSeconds",
      BigInt(MIN_SUBSCRIPTION_PERIOD_SECONDS),
      BigInt(MAX_SUBSCRIPTION_PERIOD_SECONDS)
    );

    const rawMaxRenewals = resolveMultiAlias(mandate, ["maxRenewals", "max_renewals"]);
    let maxRenewals = null;
    if (rawMaxRenewals !== null) {
      const renewalsBig = parseCanonicalDecimalOrSafeInt(
        rawMaxRenewals,
        "maxRenewals",
        1n,
        BigInt(MAX_SUBSCRIPTION_RENEWALS)
      );
      maxRenewals = Number(renewalsBig);
    }

    const rawLabel = resolveMultiAlias(mandate, ["merchantLabel", "merchant_label"]);
    if (typeof rawLabel !== "string" || rawLabel.length === 0) {
      throw new Error("merchantLabel must be a non-empty string");
    }
    const labelBytes = ASCII_ENCODER.encode(rawLabel).length;
    if (labelBytes === 0 || labelBytes > MAX_SUBSCRIPTION_LABEL_BYTES) {
      throw new Error(
        `merchantLabel length ${labelBytes} bytes must be in 1..=${MAX_SUBSCRIPTION_LABEL_BYTES}`
      );
    }
    if (rawLabel.trim().length === 0) {
      throw new Error("merchantLabel must contain at least one non-whitespace character");
    }
    assertNoControlChars(rawLabel, "merchantLabel");

    const rawPropertyId = resolveMultiAlias(mandate, ["propertyId", "property_id"]);
    let propertyId = 1;
    if (rawPropertyId !== null) {
      propertyId = Number(parseCanonicalDecimalOrSafeInt(rawPropertyId, "propertyId", 1n, 0xffffffffn));
    }

    const rawAsset = mandate.asset !== undefined ? mandate.asset : null;
    let asset = null;
    if (rawAsset !== null) {
      if (!isValidToken(rawAsset, MAX_TOKEN_LEN)) {
        throw new Error("Invalid mandate asset token");
      }
      assertNotRetiredPrefix(rawAsset, "asset");
      asset = rawAsset;
    }

    const rawMerchantPk = resolveMultiAlias(mandate, ["merchantPubkey", "merchant_pubkey"]);
    let merchantPubkey = null;
    if (rawMerchantPk !== null) {
      merchantPubkey = validateCompressedPubkeyHex(rawMerchantPk, "merchantPubkey");
    }

    const rawMandateId = resolveMultiAlias(mandate, ["mandateId", "mandate_id"]);
    let mandateId = null;
    if (rawMandateId !== null) {
      mandateId = parseCanonicalHex(rawMandateId, "mandateId", { minChars: 64, maxChars: 64 });
      if (mandateId === "00".repeat(32)) {
        throw new Error("mandateId must not be all zeros");
      }
    }

    const rawStart = resolveMultiAlias(mandate, ["startUnix", "start_unix"]);
    const rawExpires = resolveMultiAlias(mandate, ["expiresAtUnix", "expires_at_unix"]);
    let startUnix = null;
    let expiresAtUnix = null;
    if (rawStart !== null) {
      startUnix = Number(parseCanonicalDecimalOrSafeInt(rawStart, "startUnix", 1n, MAX_EXPIRY_UNIX));
    }
    if (rawExpires !== null) {
      const expBig = parseCanonicalDecimalOrSafeInt(
        rawExpires,
        "expiresAtUnix",
        1n,
        MAX_EXPIRY_UNIX
      );
      if (startUnix !== null && expBig <= BigInt(startUnix)) {
        throw new Error(`expiresAtUnix (${expBig}) must be strictly greater than startUnix (${startUnix})`);
      }
      const nowUnix = resolveNowUnix(opts);
      if (nowUnix > expBig) {
        throw new Error(`Subscription mandate expired (now=${nowUnix} > expiresAtUnix=${expBig})`);
      }
      expiresAtUnix = Number(expBig);
    }

    const rawAutoApprove = resolveMultiAlias(mandate, [
      "autoApproveUnderCap",
      "auto_approve_under_cap",
    ]);
    if (rawAutoApprove !== null && typeof rawAutoApprove !== "boolean") {
      throw new Error("autoApproveUnderCap must be a boolean");
    }

    const worstCaseByRenewals =
      maxRenewals !== null ? maxPerPeriodBig * BigInt(maxRenewals) : maxLifetimeBig;
    const effectiveWorstCase =
      worstCaseByRenewals < maxLifetimeBig ? worstCaseByRenewals : maxLifetimeBig;
    if (
      mandate.worst_case_spend_atomic !== undefined &&
      mandate.worst_case_spend_atomic !== effectiveWorstCase.toString()
    ) {
      throw new Error("worst_case_spend_atomic does not match computed cap");
    }

    return {
      ok: true,
      value: {
        kind: "subscription_mandate",
        version: 1,
        mandate_id: mandateId,
        merchant_pubkey: merchantPubkey,
        recipient,
        net: rawNet,
        property_id: propertyId,
        asset,
        max_per_period_atomic: maxPerPeriodBig.toString(),
        max_lifetime_atomic: maxLifetimeBig.toString(),
        worst_case_spend_atomic: effectiveWorstCase.toString(),
        period_seconds: Number(periodBig),
        max_renewals: maxRenewals,
        start_unix: startUnix,
        expires_at_unix: expiresAtUnix,
        merchant_label: rawLabel,
        protocol_fee_bps: 0,
        auto_approve_under_cap: rawAutoApprove === true,
      },
    };
  } catch (err) {
    return { ok: false, error: err && err.message ? err.message : String(err) };
  }
}

/**
 * Compute an injective, domain-separated SHA-256 digest over all canonical fields
 * of a validated SubscriptionMandate for TOCTOU binding between queue and approval.
 */
export function computeSubscriptionMandateDigest(mandate) {
  const w = new ByteWriter();
  w.pushAscii(PENDING_MANDATE_DIGEST_DOMAIN);
  w.pushU8(mandate.version);
  if (mandate.mandate_id !== null && mandate.mandate_id !== undefined) {
    w.pushU8(1);
    w.pushBytes(hexToBytes(mandate.mandate_id));
  } else {
    w.pushU8(0);
  }
  if (mandate.merchant_pubkey !== null && mandate.merchant_pubkey !== undefined) {
    w.pushU8(1);
    w.pushBytes(hexToBytes(mandate.merchant_pubkey));
  } else {
    w.pushU8(0);
  }
  const recBytes = ASCII_ENCODER.encode(mandate.recipient);
  w.pushU32BE(recBytes.length);
  w.pushBytes(recBytes);
  w.pushU32BE(mandate.net.length);
  w.pushAscii(mandate.net);
  w.pushU32BE(mandate.property_id);
  if (mandate.asset !== null && mandate.asset !== undefined) {
    w.pushU8(1);
    w.pushU32BE(mandate.asset.length);
    w.pushAscii(mandate.asset);
  } else {
    w.pushU8(0);
  }
  w.pushU64BE(BigInt(mandate.max_per_period_atomic));
  w.pushU64BE(BigInt(mandate.max_lifetime_atomic));
  w.pushU64BE(BigInt(mandate.period_seconds));
  if (mandate.max_renewals !== null && mandate.max_renewals !== undefined) {
    w.pushU8(1);
    w.pushU32BE(mandate.max_renewals);
  } else {
    w.pushU8(0);
  }
  if (mandate.start_unix !== null && mandate.start_unix !== undefined) {
    w.pushU8(1);
    w.pushU64BE(BigInt(mandate.start_unix));
  } else {
    w.pushU8(0);
  }
  if (mandate.expires_at_unix !== null && mandate.expires_at_unix !== undefined) {
    w.pushU8(1);
    w.pushU64BE(BigInt(mandate.expires_at_unix));
  } else {
    w.pushU8(0);
  }
  const lblBytes = ASCII_ENCODER.encode(mandate.merchant_label);
  w.pushU32BE(lblBytes.length);
  w.pushBytes(lblBytes);
  w.pushU16BE(mandate.protocol_fee_bps);
  w.pushU8(mandate.auto_approve_under_cap ? 1 : 0);
  return sha256Hex(w.toUint8Array());
}

// ---------------------------------------------------------------------------
// Offline RFC 9162 SHA-256 (0x00/0x01) Commerce Receipt Verifier
// ---------------------------------------------------------------------------

/** RFC 9162 §2.1 left-subtree split size: largest power of two strictly less than count. */
export function receiptMerkleSplit(count) {
  if (!Number.isSafeInteger(count) || count <= 1) return 0;
  let k = 1;
  while (k * 2 < count) k *= 2;
  return k;
}

/** RFC 9162 `0x00`-prefixed leaf hash: `SHA256(0x00 || dataBytes)`. */
export function rfc9162LeafHash(dataBytes) {
  const preimage = new Uint8Array(1 + dataBytes.length);
  preimage[0] = 0x00;
  preimage.set(dataBytes, 1);
  return sha256(preimage);
}

/** Mastercoin journal leaf hash matching `receipt_merkle.rs::leaf_hash_bytes`. */
export function rfc9162ChainLeafHash(chainHashHex) {
  const canonical = parseCanonicalHex(chainHashHex, "chain_hash", { minChars: 64, maxChars: 64 });
  const labelBytes = ASCII_ENCODER.encode(`${LEAF_CHAIN_HASH_LABEL}${canonical}`);
  return rfc9162LeafHash(labelBytes);
}

/** RFC 9162 `0x01`-prefixed internal node hash: `SHA256(0x01 || left[32] || right[32])`. */
export function rfc9162NodeHash(leftBytes, rightBytes) {
  const preimage = new Uint8Array(1 + 32 + 32);
  preimage[0] = 0x01;
  preimage.set(leftBytes, 1);
  preimage.set(rightBytes, 33);
  return sha256(preimage);
}

/**
 * Reconstruct the RFC 9162 §2.1.3 Merkle root from `(index, count, leafHashBytes, pathHexList)`.
 */
export function verifyRfc9162InclusionPath(index, count, leafHashBytes, pathHexList) {
  if (!Number.isSafeInteger(count) || count < 1 || count > MAX_WITNESS_PREFIX_ENTRIES) {
    throw new Error(`Invalid Merkle tree count ${String(count)} (expected 1..=${MAX_WITNESS_PREFIX_ENTRIES})`);
  }
  if (!Number.isSafeInteger(index) || index < 0 || index >= count) {
    throw new Error(`Merkle leaf index ${String(index)} out of window for count ${count}`);
  }
  if (!(leafHashBytes instanceof Uint8Array) || leafHashBytes.length !== 32) {
    throw new Error("leafHashBytes must be a 32-byte Uint8Array");
  }
  if (!Array.isArray(pathHexList)) {
    throw new Error("Merkle inclusion path must be an array");
  }

  const isRightChild = [];
  let curIdx = index;
  let curCnt = count;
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
  const depth = isRightChild.length;
  if (pathHexList.length !== depth) {
    throw new Error(
      `Invalid RFC 9162 inclusion path length: expected ${depth}, got ${pathHexList.length}`
    );
  }

  let acc = leafHashBytes;
  for (let step = 0; step < depth; step += 1) {
    const sibHex = parseCanonicalHex(pathHexList[step], `proof[${step}]`, {
      minChars: 64,
      maxChars: 64,
    });
    const sibBytes = hexToBytes(sibHex);
    const rightChild = isRightChild[depth - 1 - step];
    acc = rightChild ? rfc9162NodeHash(sibBytes, acc) : rfc9162NodeHash(acc, sibBytes);
  }
  return acc;
}

/**
 * Offline zero-network commerce receipt verifier:
 * - Verifies RFC 9162 SHA-256 (`0x00`/`0x01`) Merkle inclusion proof against `merkleRoot`
 * - Verifies exact `BigInt` total conservation across splits or payout/refund/fee components
 * - Enforces zero-tollman (`protocolFeeBps === 0` if present) and rejects retired/Exodus recipients
 * Never throws; returns `{ ok: true, value }` or `{ ok: false, error }`.
 */
export function verifyCommerceReceipt(receipt) {
  try {
    if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) {
      return { ok: false, error: "receipt must be a plain object" };
    }
    const proto = Object.getPrototypeOf(receipt);
    if (proto !== Object.prototype && proto !== null) {
      return { ok: false, error: "receipt must be a plain object" };
    }

    const rawFeeBps = resolveMultiAlias(receipt, ["protocolFeeBps", "protocol_fee_bps"]);
    if (rawFeeBps !== null && rawFeeBps !== 0) {
      throw new Error(`Zero-tollman violation: receipt protocolFeeBps must be 0, got ${String(rawFeeBps)}`);
    }

    const rawRoot = resolveMultiAlias(receipt, ["merkleRoot", "merkle_root"]);
    const merkleRoot = parseCanonicalHex(rawRoot, "merkleRoot", { minChars: 64, maxChars: 64 });
    if (merkleRoot === "00".repeat(32)) {
      throw new Error("merkleRoot must not be all zeros");
    }

    const rawIndex = resolveMultiAlias(receipt, ["index", "leafIndex", "leaf_index"]);
    const rawCount = resolveMultiAlias(receipt, ["count", "treeSize", "tree_size", "entryCount", "entry_count"]);
    if (typeof rawIndex !== "number" || !Number.isSafeInteger(rawIndex) || rawIndex < 0) {
      throw new Error("receipt index must be a non-negative safe integer");
    }
    if (typeof rawCount !== "number" || !Number.isSafeInteger(rawCount) || rawCount < 1) {
      throw new Error("receipt count must be a positive safe integer");
    }

    const rawProof = resolveMultiAlias(receipt, [
      "proof",
      "path",
      "inclusionPath",
      "inclusion_path",
    ]);
    if (!Array.isArray(rawProof)) {
      throw new Error("receipt proof/path must be an array of 64-char hex hashes");
    }

    // Derive or validate the 32-byte RFC 9162 leaf hash.
    const rawChainHash = resolveMultiAlias(receipt, ["chainHash", "chain_hash"]);
    const rawLeafPayloadHex = resolveMultiAlias(receipt, ["leafPayloadHex", "leaf_payload_hex"]);
    const rawLeafPayload = resolveMultiAlias(receipt, ["leafPayload", "leaf_payload"]);
    const rawLeafHash = resolveMultiAlias(receipt, ["leafHash", "leaf_hash"]);

    let leafHashBytes = null;
    if (rawChainHash !== null) {
      leafHashBytes = rfc9162ChainLeafHash(rawChainHash);
    } else if (rawLeafPayloadHex !== null) {
      const cleanHex = parseCanonicalHex(rawLeafPayloadHex, "leafPayloadHex", {
        minChars: 2,
        maxChars: 8192,
      });
      leafHashBytes = rfc9162LeafHash(hexToBytes(cleanHex));
    } else if (rawLeafPayload !== null) {
      if (typeof rawLeafPayload !== "string" || rawLeafPayload.length === 0 || rawLeafPayload.length > 4096) {
        throw new Error("leafPayload must be a non-empty string <= 4096 chars");
      }
      leafHashBytes = rfc9162LeafHash(ASCII_ENCODER.encode(rawLeafPayload));
    } else if (rawLeafHash !== null) {
      const lh = parseCanonicalHex(rawLeafHash, "leafHash", { minChars: 64, maxChars: 64 });
      leafHashBytes = hexToBytes(lh);
    } else {
      throw new Error("receipt must provide chainHash, leafPayloadHex, leafPayload, or leafHash");
    }

    const leafHashHex = bytesToHex(leafHashBytes);
    if (rawLeafHash !== null) {
      const expectedLh = parseCanonicalHex(rawLeafHash, "leafHash", { minChars: 64, maxChars: 64 });
      if (!ctEqualStrings(leafHashHex, expectedLh)) {
        throw new Error("receipt leafHash does not match derived RFC 9162 leaf hash");
      }
    }

    const computedRootBytes = verifyRfc9162InclusionPath(
      rawIndex,
      rawCount,
      leafHashBytes,
      rawProof
    );
    const computedRootHex = bytesToHex(computedRootBytes);
    if (!ctEqualStrings(computedRootHex, merkleRoot)) {
      throw new Error("RFC 9162 Merkle root mismatch (tampered proof or leaf)");
    }

    // Exact BigInt total conservation check.
    const rawTotal = resolveMultiAlias(receipt, ["totalAtomic", "total_atomic"]);
    const totalBig = parseCanonicalDecimalOrSafeInt(rawTotal, "totalAtomic", 1n, MAX_I64);

    const rawSplits = resolveMultiAlias(receipt, ["splits", "allocations", "outputs"]);
    let conservedSum = 0n;
    let componentCount = 0;

    if (rawSplits !== null) {
      if (!Array.isArray(rawSplits) || rawSplits.length === 0 || rawSplits.length > 256) {
        throw new Error("receipt splits must be a non-empty array of <= 256 entries");
      }
      for (let i = 0; i < rawSplits.length; i += 1) {
        const item = rawSplits[i];
        if (!item || typeof item !== "object" || Array.isArray(item)) {
          throw new Error(`receipt splits[${i}] must be an object`);
        }
        if (item.recipient !== undefined && item.recipient !== null) {
          assertNotRetiredPrefix(item.recipient, `splits[${i}].recipient`);
          if (item.recipient === MAINNET_EXODUS_ADDRESS || item.recipient === TESTNET_EXODUS_ADDRESS) {
            throw new Error(`splits[${i}].recipient must not be ExodusAddress`);
          }
        }
        const rawPart = resolveMultiAlias(item, ["amountAtomic", "amount_atomic", "amount"]);
        const partBig = parseCanonicalDecimalOrSafeInt(rawPart, `splits[${i}].amount`, 0n, MAX_I64);
        conservedSum += partBig;
        if (conservedSum > MAX_I64) {
          throw new Error("receipt splits sum overflows MAX_I64");
        }
        componentCount += 1;
      }
    } else {
      const rawSeller = resolveMultiAlias(receipt, ["sellerPayoutAtomic", "seller_payout_atomic"]);
      const rawBuyer = resolveMultiAlias(receipt, ["buyerRefundAtomic", "buyer_refund_atomic"]);
      const rawFee = resolveMultiAlias(receipt, ["capturedFeeAtomic", "captured_fee_atomic"]);
      if (rawSeller === null && rawBuyer === null && rawFee === null) {
        throw new Error(
          "receipt must include splits[] or payout/refund/fee atomic amounts for conservation check"
        );
      }
      const sellerBig =
        rawSeller !== null
          ? parseCanonicalDecimalOrSafeInt(rawSeller, "sellerPayoutAtomic", 0n, MAX_I64)
          : 0n;
      const buyerBig =
        rawBuyer !== null
          ? parseCanonicalDecimalOrSafeInt(rawBuyer, "buyerRefundAtomic", 0n, MAX_I64)
          : 0n;
      const feeBig =
        rawFee !== null
          ? parseCanonicalDecimalOrSafeInt(rawFee, "capturedFeeAtomic", 0n, MAX_I64)
          : 0n;
      conservedSum = sellerBig + buyerBig + feeBig;
      if (conservedSum > MAX_I64) {
        throw new Error("receipt payout/refund/fee sum overflows MAX_I64");
      }
      componentCount = 3;
    }

    if (conservedSum !== totalBig) {
      throw new Error(
        `Exact BigInt total conservation failed: components sum to ${conservedSum} != totalAtomic ${totalBig}`
      );
    }

    return {
      ok: true,
      value: {
        valid: true,
        merkle_root: merkleRoot,
        computed_root: computedRootHex,
        leaf_hash: leafHashHex,
        index: rawIndex,
        count: rawCount,
        proof_depth: rawProof.length,
        total_atomic: totalBig.toString(),
        conserved_sum_atomic: conservedSum.toString(),
        component_count: componentCount,
        protocol_fee_bps: 0,
      },
    };
  } catch (err) {
    return { ok: false, error: err && err.message ? err.message : String(err) };
  }
}

