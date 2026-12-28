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
// Freebay commerce links (issue #806): canonical mastercoin://pay and
// mastercoin://escrow URIs. These use the authority form, so they are parsed
// by a dedicated strict parser — the BIP-21 parser above still rejects `//`.
// Invariants: MAX_URI_LEN = 2048; canonical decimal integers (no sign, no
// leading zeros, no whitespace/decimals) via BigInt bounded to the signed
// i64 range 1..=9223372036854775807; canonical lowercase hex for
// seller/arbiter/memo/sig/adaptor_point; allowlisted rail tokens only;
// .onion endpoints with an optional canonical port; escrow timeouts bounded
// to 6..=100800 blocks; duplicate and unknown keys rejected fail-closed.
// ---------------------------------------------------------------------------

export const MAX_URI_LEN = 2048;
export const MAX_I64 = 9223372036854775807n;
export const FREEBAY_RAILS = Object.freeze(["btc", "msc", "xmr", "usdt", "usdc", "ltc"]);
export const ESCROW_TIMEOUT_MIN_BLOCKS = 6;
export const ESCROW_TIMEOUT_MAX_BLOCKS = 100800;
export const HIGH_TICKET_ATOMIC = 100000000000n; // 1,000 units at 1e8 atomic/unit
export const BUYER_PROTECTION_FEE_BPS = 50; // +0.5%
export const UNDO_WINDOW_MINUTES = 45;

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

export function validateOnionEndpoint(raw, field = "endpoint") {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > 300) {
    throw new Error(`${field} must be a .onion host with optional :port`);
  }
  const m = /^([a-z2-7]{16}|[a-z2-7]{56})\.onion(?::([0-9]+))?$/.exec(raw);
  if (!m) {
    throw new Error(`${field} must be a lowercase .onion host with optional :port`);
  }
  let port = null;
  if (m[2] !== undefined) {
    port = Number(parseCanonicalDecimalInt(m[2], `${field} port`, 1n, 65535n));
  }
  return { host: `${m[1]}.onion`, port };
}

export function computeBuyerProtectionFee(amountAtomic) {
  const amount = typeof amountAtomic === "bigint" ? amountAtomic : BigInt(amountAtomic);
  if (amount < 1n || amount > MAX_I64) throw new Error("amount out of i64 range");
  // +0.5% exactly: amount * 50 / 10000 == amount / 200, integer floor.
  return (amount * BigInt(BUYER_PROTECTION_FEE_BPS)) / 10000n;
}

export function freebayTrustStrip({ trusted = false, amountAtomic = 0n, adaptorPoint = null } = {}) {
  const amount = typeof amountAtomic === "bigint" ? amountAtomic : BigInt(amountAtomic || 0);
  const highTicket = amount >= HIGH_TICKET_ATOMIC;
  const direct = Boolean(trusted) && !highTicket;
  return {
    mode: direct ? "direct" : "protection",
    label: direct
      ? "Pay Direct · 0% Fee"
      : "Add Buyer Protection · +0.5% · 7d Auto-Refund",
    fee_bps: direct ? 0 : BUYER_PROTECTION_FEE_BPS,
    fee_atomic: direct ? "0" : computeBuyerProtectionFee(amount).toString(),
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

const FREEBAY_PAY_KEYS = new Set([
  "seller", "amount", "property", "rail", "memo", "sig", "endpoint", "adaptor_point", "listing",
]);
const FREEBAY_ESCROW_KEYS = new Set([
  ...FREEBAY_PAY_KEYS, "arbiter", "timeout_blocks",
]);

export function parseFreebayUri(rawUri) {
  if (typeof rawUri !== "string" || rawUri.length === 0 || rawUri.length > MAX_URI_LEN) {
    throw new Error("Freebay URI is empty or exceeds 2048-byte limit");
  }
  assertNoControlChars(rawUri, "Freebay URI");
  if (rawUri !== rawUri.trim()) throw new Error("Freebay URI must not have surrounding whitespace");
  const m = /^mastercoin:\/\/(pay|escrow)\?(.+)$/.exec(rawUri);
  if (!m) throw new Error("Freebay URI must be mastercoin://pay?... or mastercoin://escrow?...");
  const kind = m[1];
  const allowed = kind === "escrow" ? FREEBAY_ESCROW_KEYS : FREEBAY_PAY_KEYS;
  const fields = Object.create(null);
  for (const pair of m[2].split("&")) {
    if (!pair) throw new Error("Empty query segment in Freebay URI");
    const eq = pair.indexOf("=");
    if (eq <= 0) throw new Error(`Malformed query parameter: ${pair}`);
    const key = pair.slice(0, eq);
    const val = pair.slice(eq + 1);
    if (!/^[a-z_]+$/.test(key)) throw new Error(`Non-canonical query key: ${key}`);
    if (Object.hasOwn(fields, key)) throw new Error(`Duplicate query parameter rejected: ${key}`);
    if (!allowed.has(key)) throw new Error(`Unknown Freebay ${kind} parameter rejected: ${key}`);
    if (val.length === 0 || val.includes("%") || val.includes("+")) {
      throw new Error(`Freebay parameter ${key} must be raw canonical text (no percent/plus encoding)`);
    }
    assertNoControlChars(val, `Freebay parameter ${key}`);
    fields[key] = val;
  }
  if (!fields.seller) throw new Error("Freebay URI requires seller");
  if (!fields.amount) throw new Error("Freebay URI requires amount");
  if (!fields.property) throw new Error("Freebay URI requires property");
  if (!fields.rail) throw new Error("Freebay URI requires rail");
  const seller = parseCanonicalHex(fields.seller, "seller");
  const amount = parseCanonicalDecimalInt(fields.amount, "amount");
  const property = parseCanonicalDecimalInt(fields.property, "property");
  if (!FREEBAY_RAILS.includes(fields.rail)) {
    throw new Error(`Invalid rail token: ${fields.rail}`);
  }
  const out = {
    kind,
    scheme: "mastercoin",
    seller,
    amount_atomic: amount.toString(),
    property_id: property.toString(),
    rail: fields.rail,
    memo: fields.memo ? parseCanonicalHex(fields.memo, "memo") : null,
    sig: fields.sig ? parseCanonicalHex(fields.sig, "sig") : null,
    endpoint: fields.endpoint ? validateOnionEndpoint(fields.endpoint) : null,
    adaptor_point: fields.adaptor_point
      ? parseCanonicalHex(fields.adaptor_point, "adaptor_point", { minChars: 66, maxChars: 66 })
      : null,
    listing: fields.listing
      ? parseCanonicalDecimalInt(fields.listing, "listing").toString()
      : null,
    arbiter: null,
    timeout_blocks: null,
  };
  if (kind === "escrow") {
    if (!fields.arbiter) throw new Error("Freebay escrow URI requires arbiter");
    if (!fields.timeout_blocks) throw new Error("Freebay escrow URI requires timeout_blocks");
    out.arbiter = parseCanonicalHex(fields.arbiter, "arbiter");
    out.timeout_blocks = Number(
      parseCanonicalDecimalInt(
        fields.timeout_blocks, "timeout_blocks",
        BigInt(ESCROW_TIMEOUT_MIN_BLOCKS), BigInt(ESCROW_TIMEOUT_MAX_BLOCKS)
      )
    );
  } else if (fields.arbiter || fields.timeout_blocks) {
    throw new Error("Freebay pay URI must not carry escrow-only parameters");
  }
  return out;
}

const CHECKOUT_KEYS = new Set([
  "uri", "kind", "seller", "arbiter", "amount_atomic", "amount", "property_id", "property",
  "rail", "memo", "sig", "endpoint", "adaptor_point", "listing", "timeout_blocks", "trusted",
]);

/** Strict schema validation for a Freebay checkout request (object or URI form). */
export function validateFreebayCheckout(input) {
  if (typeof input === "string") {
    return { ok: true, value: parseFreebayUri(input) };
  }
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    return { ok: false, error: "checkout must be a Freebay URI string or a plain object" };
  }
  try {
    for (const k of Object.keys(input)) {
      if (!CHECKOUT_KEYS.has(k)) throw new Error(`Unknown checkout field rejected: ${k}`);
    }
    if (typeof input.uri === "string") {
      if (Object.keys(input).length !== 1) throw new Error("URI-form checkout must carry no extra fields");
      return { ok: true, value: parseFreebayUri(input.uri) };
    }
    const kind = input.kind === undefined ? "pay" : input.kind;
    if (kind !== "pay" && kind !== "escrow") throw new Error(`Invalid checkout kind: ${String(kind)}`);
    const pairs = [];
    const query = { set: (k, v) => pairs.push(`${k}=${v}`) };
    const seller = parseCanonicalHex(input.seller, "seller");
    const amountRaw = input.amount_atomic ?? input.amount;
    const amount = parseCanonicalDecimalInt(
      typeof amountRaw === "string" ? amountRaw : "", "amount");
    const propertyRaw = input.property_id ?? input.property;
    const property = parseCanonicalDecimalInt(
      typeof propertyRaw === "string" ? propertyRaw : "", "property");
    if (!FREEBAY_RAILS.includes(input.rail)) throw new Error(`Invalid rail token: ${String(input.rail)}`);
    query.set("seller", seller);
    query.set("amount", amount.toString());
    query.set("property", property.toString());
    query.set("rail", input.rail);
    for (const k of ["memo", "sig", "endpoint", "adaptor_point", "listing"]) {
      if (input[k] !== undefined && input[k] !== null) query.set(k, String(input[k]));
    }
    if (kind === "escrow") {
      if (input.arbiter !== undefined) query.set("arbiter", String(input.arbiter));
      if (input.timeout_blocks !== undefined) {
        query.set("timeout_blocks",
          typeof input.timeout_blocks === "number" && Number.isSafeInteger(input.timeout_blocks)
            ? String(input.timeout_blocks) : String(input.timeout_blocks ?? ""));
      }
    }
    const parsed = parseFreebayUri(`mastercoin://${kind}?${pairs.join("&")}`);
    return { ok: true, value: { ...parsed, trusted: input.trusted === true } };
  } catch (err) {
    return { ok: false, error: err.message || String(err) };
  }
}
