/**
 * `.well-known/mastercoin-catalog.json` schema builder, canonical deterministic JSON
 * serializer, SHA-256 digest computation, GS1 GTIN-14 shard computation, and strict
 * fail-closed catalog & listing validator.
 *
 * Aligned with `doc/mastercoin/FEDERATED-COMMERCE-DISCOVERY.md` §§2–3 and
 * `contrib/mastercoin/merchant-bridge/merchant_bridge.py`.
 */

import {
  MAX_ATOMIC,
  MAX_U64,
  MIN_ATOMIC,
  VALID_NETWORKS,
  concatBytes,
  constantTimeEqual,
  hasControlChars,
  isAscii,
  isCanonicalLowerHex,
  isValidCompressedPubkeyHex,
  parseExactBigInt,
  sha256Bytes,
  sha256Hex,
} from "./crypto.mjs";
import { validateOriginUrl } from "./origin.mjs";
import { isValidUriToken, parsePaymentLink } from "./payment_link.mjs";
import { MAX_WITNESS_PREFIX_ENTRIES, buildReceiptMerkleTree } from "./receipt.mjs";

export const CATALOG_VERSION_V1 = 1;
export const DISCOVERY_MAX_MANIFEST_TTL_SECS = 30n * 86400n;
export const MAX_LISTING_TTL_SECS = 90n * 86400n;
export const MAX_CLOCK_SKEW_SECS = 300n;
export const MAX_JSON_DEPTH = 16;
export const MAX_JSON_NODES = 200_000;
export const MAX_STRING_LEN = 4096;
export const MAX_TITLE_LEN = 300;
export const MAX_LISTING_ID_LEN = 128;
export const EMPTY_MERKLE_ROOT = "0".repeat(64);
export const GTIN_SHARD_DOMAIN = "Mastercoin/GtinShard/v1\0";

const ASCII_DIGITS_RE = /^[0-9]+$/;
const CATEGORY_SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const GEOHASH_CELL_RE = /^[0-9bcdefghjkmnpqrstuvwxyz]{3,6}$/;
const ZIP3_REGION_RE = /^[A-Z]{2}[0-9]{3}$/;
const ZIP3_LOCAL_RE = /^[0-9]{3}$/;
const LISTING_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;

const ALLOWED_CATALOG_KEYS = new Set([
  "version",
  "merchant_pubkey",
  "origin",
  "revision",
  "issued_at_unix",
  "expires_at_unix",
  "network",
  "prev_manifest_digest",
  "entry_count",
  "catalog_merkle_root",
  "entries",
  "name",
  "signature",
]);

const ALLOWED_LISTING_KEYS = new Set([
  "listing_id",
  "seller_pubkey",
  "title",
  "description",
  "price_atomic",
  "asset",
  "category",
  "network",
  "created_at_unix",
  "expires_at_unix",
  "stock_qty",
  "gtin14",
  "geohash",
  "zip3_region",
  "zip3",
  "payment_link",
  "media_sha256s",
  "signature",
]);

/**
 * Compute GS1 Mod-10 check digit for data digits (all digits except check digit).
 * @param {string} dataDigits
 * @returns {number}
 */
export function gtinCheckDigit(dataDigits) {
  if (typeof dataDigits !== "string" || !ASCII_DIGITS_RE.test(dataDigits)) {
    throw new Error(`GTIN data digits must be ASCII digits: ${dataDigits}`);
  }
  let total = 0;
  let weight = 3;
  for (let i = dataDigits.length - 1; i >= 0; i--) {
    total += (dataDigits.charCodeAt(i) - 48) * weight;
    weight = weight === 3 ? 1 : 3;
  }
  return (10 - (total % 10)) % 10;
}

/**
 * Validate and normalize an 8/12/13/14-digit GS1 GTIN to canonical 14-digit string.
 * Rejects all-zero GTINs and invalid check digits.
 * @param {string} raw
 * @returns {string}
 */
export function normalizeGtin14(raw) {
  if (typeof raw !== "string") {
    throw new TypeError("GTIN must be a string");
  }
  const cleaned = raw.trim().replace(/[ -]+/g, "");
  if (!ASCII_DIGITS_RE.test(cleaned)) {
    throw new Error(`GTIN must contain only ASCII digits: ${raw}`);
  }
  if (![8, 12, 13, 14].includes(cleaned.length)) {
    throw new Error(`Invalid GTIN length ${cleaned.length}: ${raw}`);
  }
  const gtin14 = cleaned.padStart(14, "0");
  if (gtin14 === "00000000000000") {
    throw new Error("All-zero GTIN is rejected");
  }
  const expected = gtinCheckDigit(cleaned.slice(0, -1));
  const actual = cleaned.charCodeAt(cleaned.length - 1) - 48;
  if (expected !== actual) {
    throw new Error(`Invalid GS1 GTIN check digit for ${raw}`);
  }
  return gtin14;
}

/**
 * Return true iff `raw` is a valid GS1 GTIN (8/12/13/14 digits, valid Mod-10 check digit, non-zero).
 * @param {unknown} raw
 * @returns {boolean}
 */
export function validateGtin14(raw) {
  try {
    normalizeGtin14(raw);
    return true;
  } catch {
    return false;
  }
}

/**
 * Compute the 1-byte consistent GTIN shard bucket `0..=255` matching
 * `FEDERATED-COMMERCE-DISCOVERY.md` §3.1:
 * `SHA256("Mastercoin/GtinShard/v1\0" || gtin14)[0]`.
 * @param {string} rawGtin
 * @returns {number}
 */
export function computeGtinShard(rawGtin) {
  const gtin14 = normalizeGtin14(rawGtin);
  return sha256Bytes(concatBytes(GTIN_SHARD_DOMAIN, gtin14))[0];
}

/**
 * Deterministic canonical JSON serializer:
 * - Recursively sorts object keys lexicographically
 * - Compact output (no whitespace)
 * - Rejects `NaN`, `Infinity`, `-Infinity`, `undefined`, functions, symbols, raw `BigInt`,
 *   circular references, excessive depth (`> 16`), excessive node count (`> 200_000`),
 *   and strings with control characters.
 *
 * @param {unknown} value
 * @returns {string}
 */
export function serializeCanonicalJson(value) {
  let nodes = 0;

  function serialize(val, depth) {
    if (depth > MAX_JSON_DEPTH) {
      throw new Error(`JSON nesting depth exceeds maximum (${MAX_JSON_DEPTH})`);
    }
    nodes++;
    if (nodes > MAX_JSON_NODES) {
      throw new Error(`JSON node budget exceeds maximum (${MAX_JSON_NODES})`);
    }

    if (val === null) return "null";
    const t = typeof val;
    if (t === "boolean") return val ? "true" : "false";
    if (t === "number") {
      if (!Number.isFinite(val)) {
        throw new Error(`Non-finite number rejected in canonical JSON: ${val}`);
      }
      // Normalize -0 to 0
      return Object.is(val, -0) ? "0" : JSON.stringify(val);
    }
    if (t === "string") {
      if (val.length > MAX_STRING_LEN) {
        throw new Error(`String exceeds MAX_STRING_LEN (${MAX_STRING_LEN})`);
      }
      if (hasControlChars(val)) {
        throw new Error("Control character rejected in canonical JSON string");
      }
      return JSON.stringify(val);
    }
    if (t === "bigint") {
      throw new TypeError("Raw BigInt cannot be serialized to canonical JSON; encode as canonical decimal string");
    }
    if (t !== "object") {
      throw new TypeError(`Unsupported value type in canonical JSON: ${t}`);
    }

    if (Array.isArray(val)) {
      const parts = [];
      for (let i = 0; i < val.length; i++) {
        parts.push(serialize(val[i], depth + 1));
      }
      return "[" + parts.join(",") + "]";
    }

    const proto = Object.getPrototypeOf(val);
    if (proto !== Object.prototype && proto !== null) {
      throw new TypeError("Only plain objects are permitted in canonical JSON");
    }

    const keys = Object.keys(val).sort();
    const parts = [];
    for (const k of keys) {
      if (k.length > MAX_STRING_LEN || hasControlChars(k)) {
        throw new Error(`Invalid object key in canonical JSON: "${k}"`);
      }
      const propVal = val[k];
      if (propVal === undefined) {
        throw new TypeError(`Undefined property "${k}" rejected in canonical JSON`);
      }
      parts.push(JSON.stringify(k) + ":" + serialize(propVal, depth + 1));
    }
    return "{" + parts.join(",") + "}";
  }

  return serialize(value, 0);
}

/**
 * Compute SHA-256 digest (64 lowercase hex chars) over the canonical JSON encoding of `obj`.
 * @param {unknown} obj
 * @returns {string}
 */
export function computeCatalogDigest(obj) {
  return sha256Hex(serializeCanonicalJson(obj));
}

/**
 * Compute the RFC 9162 catalog Merkle root over an array of listing entries.
 * Each entry's chain-hash input is `SHA256(serializeCanonicalJson(entry))`.
 * Returns `EMPTY_MERKLE_ROOT` (`"0".repeat(64)`) when `entries.length === 0`.
 * @param {object[]} entries
 * @returns {string}
 */
export function computeCatalogMerkleRoot(entries) {
  if (!Array.isArray(entries)) {
    throw new TypeError("entries must be an array");
  }
  if (entries.length === 0) {
    return EMPTY_MERKLE_ROOT;
  }
  if (entries.length > MAX_WITNESS_PREFIX_ENTRIES) {
    throw new RangeError(
      `Catalog entry count ${entries.length} exceeds MAX_WITNESS_PREFIX_ENTRIES (${MAX_WITNESS_PREFIX_ENTRIES})`,
    );
  }
  const entryDigests = entries.map((e) => computeCatalogDigest(e));
  return buildReceiptMerkleTree(entryDigests).root;
}

/**
 * Strict fail-closed validator for a single catalog listing entry.
 *
 * @param {object} listing
 * @param {{ nowUnix?: bigint | number | string, expectedNetwork?: "mainnet" | "signet" | "regtest" }} [options]
 * @returns {{ valid: true, priceAtomic: bigint, digest: string } | { valid: false, errors: string[] }}
 */
export function validateListing(listing, options = {}) {
  const errors = [];
  if (!listing || typeof listing !== "object" || Array.isArray(listing)) {
    return { valid: false, errors: ["Listing must be a plain object"] };
  }

  for (const key of Object.keys(listing)) {
    if (!ALLOWED_LISTING_KEYS.has(key)) {
      errors.push(`Unknown listing key rejected: "${key}"`);
    }
  }

  if (typeof listing.listing_id !== "string" || !LISTING_ID_RE.test(listing.listing_id)) {
    errors.push("listing_id must be 1..=128 ASCII chars matching [A-Za-z0-9._:-]");
  }
  if (!isValidCompressedPubkeyHex(listing.seller_pubkey)) {
    errors.push("seller_pubkey must be a valid 33-byte compressed secp256k1 pubkey hex");
  }
  if (
    typeof listing.title !== "string" ||
    listing.title.trim().length === 0 ||
    listing.title.length > MAX_TITLE_LEN ||
    hasControlChars(listing.title)
  ) {
    errors.push(`title must be a non-empty string (<= ${MAX_TITLE_LEN} chars) without control chars`);
  }
  if (listing.description !== undefined) {
    if (
      typeof listing.description !== "string" ||
      listing.description.length > MAX_STRING_LEN ||
      hasControlChars(listing.description)
    ) {
      errors.push("description must be a string within MAX_STRING_LEN without control chars");
    }
  }

  let priceAtomic = 0n;
  try {
    priceAtomic = parseExactBigInt(listing.price_atomic, {
      min: MIN_ATOMIC,
      max: MAX_ATOMIC,
      name: "price_atomic",
    });
  } catch (err) {
    errors.push(err.message);
  }

  if (!isValidUriToken(listing.asset, 32)) {
    errors.push(`Invalid asset token: ${listing.asset}`);
  }
  if (typeof listing.category !== "string" || !CATEGORY_SLUG_RE.test(listing.category)) {
    errors.push("category must be a lowercase slug matching [a-z0-9][a-z0-9_-]{0,63}");
  }
  if (typeof listing.network !== "string" || !VALID_NETWORKS.includes(listing.network)) {
    errors.push(`Unsupported listing network: ${listing.network}`);
  } else if (options.expectedNetwork !== undefined && listing.network !== options.expectedNetwork) {
    errors.push(
      `Cross-network listing mismatch: got "${listing.network}", expected "${options.expectedNetwork}"`,
    );
  }

  let createdAt = 0n;
  let expiresAt = 0n;
  try {
    createdAt = parseExactBigInt(listing.created_at_unix, {
      min: 1n,
      max: MAX_U64,
      name: "created_at_unix",
    });
  } catch (err) {
    errors.push(err.message);
  }
  try {
    expiresAt = parseExactBigInt(listing.expires_at_unix, {
      min: 1n,
      max: MAX_U64,
      name: "expires_at_unix",
    });
  } catch (err) {
    errors.push(err.message);
  }

  if (createdAt > 0n && expiresAt > 0n) {
    if (expiresAt <= createdAt) {
      errors.push("expires_at_unix must be strictly greater than created_at_unix");
    } else if (expiresAt - createdAt > MAX_LISTING_TTL_SECS) {
      errors.push(`Listing TTL exceeds MAX_LISTING_TTL_SECS (${MAX_LISTING_TTL_SECS}s)`);
    }
  }

  if (options.nowUnix !== undefined && createdAt > 0n && expiresAt > 0n) {
    try {
      const now = parseExactBigInt(options.nowUnix, { min: 0n, max: MAX_U64, name: "nowUnix" });
      if (createdAt > now + MAX_CLOCK_SKEW_SECS) {
        errors.push(`Listing created_at_unix (${createdAt}) exceeds future clock skew (+300s)`);
      }
      if (now >= expiresAt) {
        errors.push(`Listing expired: nowUnix (${now}) >= expires_at_unix (${expiresAt})`);
      }
    } catch (err) {
      errors.push(err.message);
    }
  }

  if (listing.stock_qty !== undefined) {
    try {
      parseExactBigInt(listing.stock_qty, { min: 0n, max: MAX_ATOMIC, name: "stock_qty" });
    } catch (err) {
      errors.push(err.message);
    }
  }

  if (listing.gtin14 !== undefined) {
    if (typeof listing.gtin14 !== "string" || listing.gtin14.length !== 14 || !validateGtin14(listing.gtin14)) {
      errors.push(`Invalid canonical GTIN-14: ${listing.gtin14}`);
    }
  }

  if (listing.geohash !== undefined) {
    if (typeof listing.geohash !== "string" || !GEOHASH_CELL_RE.test(listing.geohash)) {
      errors.push("geohash must be 3..=6 lowercase geohash base32 chars ([0-9b-hjkmnp-z])");
    }
  }

  if (listing.zip3_region !== undefined) {
    if (typeof listing.zip3_region !== "string" || !ZIP3_REGION_RE.test(listing.zip3_region)) {
      errors.push("zip3_region must be ISO alpha-2 + 3 digits (e.g. US752)");
    }
  }

  if (listing.zip3 !== undefined) {
    if (typeof listing.zip3 !== "string" || !ZIP3_LOCAL_RE.test(listing.zip3)) {
      errors.push("zip3 must be exactly 3 ASCII digits");
    }
  }

  if (listing.media_sha256s !== undefined) {
    if (!Array.isArray(listing.media_sha256s) || listing.media_sha256s.length > 32) {
      errors.push("media_sha256s must be an array of <= 32 64-char lowercase hex hashes");
    } else {
      for (let i = 0; i < listing.media_sha256s.length; i++) {
        if (!isCanonicalLowerHex(listing.media_sha256s[i], 32)) {
          errors.push(`media_sha256s[${i}] must be a 64-char lowercase hex SHA-256 digest`);
        }
      }
    }
  }

  if (listing.payment_link !== undefined) {
    try {
      const parsedLink = parsePaymentLink(listing.payment_link, {
        expectedNetwork: VALID_NETWORKS.includes(listing.network) ? listing.network : undefined,
      });
      if (priceAtomic > 0n && parsedLink.amt !== priceAtomic) {
        errors.push(
          `payment_link amt (${parsedLink.amt}) does not match listing price_atomic (${priceAtomic})`,
        );
      }
      if (isValidUriToken(listing.asset, 32) && parsedLink.asset !== listing.asset) {
        errors.push(
          `payment_link asset (${parsedLink.asset}) does not match listing asset (${listing.asset})`,
        );
      }
    } catch (err) {
      errors.push(`Invalid payment_link: ${err.message}`);
    }
  }

  if (errors.length > 0) {
    return { valid: false, errors };
  }

  let digest;
  try {
    digest = computeCatalogDigest(listing);
  } catch (err) {
    return { valid: false, errors: [err.message] };
  }

  return { valid: true, priceAtomic, digest };
}

/**
 * Build and validate a canonical `.well-known/mastercoin-catalog.json` object.
 *
 * @param {{
 *   merchant_pubkey: string,
 *   origin: string,
 *   revision?: number,
 *   issued_at_unix: number,
 *   expires_at_unix: number,
 *   network?: "mainnet" | "signet" | "regtest",
 *   prev_manifest_digest?: string,
 *   entries: object[],
 *   name?: string,
 *   allowOnion?: boolean,
 * }} params
 * @returns {object}
 */
export function buildCatalog(params) {
  if (!params || typeof params !== "object") {
    throw new TypeError("params must be an object");
  }
  const revision = params.revision ?? 1;
  const network = params.network ?? "mainnet";
  const prevDigest = params.prev_manifest_digest ?? EMPTY_MERKLE_ROOT;
  const entries = params.entries ?? [];

  if (!Array.isArray(entries)) {
    throw new TypeError("entries must be an array");
  }

  const normalizedOrigin = validateOriginUrl(params.origin, {
    allowOnion: Boolean(params.allowOnion),
  }).origin;

  const merkleRoot = computeCatalogMerkleRoot(entries);

  const catalog = {
    version: CATALOG_VERSION_V1,
    merchant_pubkey: params.merchant_pubkey,
    origin: normalizedOrigin,
    revision,
    issued_at_unix: params.issued_at_unix,
    expires_at_unix: params.expires_at_unix,
    network,
    prev_manifest_digest: prevDigest,
    entry_count: entries.length,
    catalog_merkle_root: merkleRoot,
    entries,
  };
  if (params.name !== undefined) {
    catalog.name = params.name;
  }

  const check = validateCatalog(catalog, {
    allowOnion: Boolean(params.allowOnion),
  });
  if (!check.valid) {
    throw new Error(`Invalid catalog: ${check.errors.join("; ")}`);
  }
  return catalog;
}

/**
 * Strict fail-closed validator for a `.well-known/mastercoin-catalog.json` document.
 *
 * @param {object} catalog
 * @param {{
 *   nowUnix?: bigint | number | string,
 *   expectedOrigin?: string,
 *   expectedNetwork?: "mainnet" | "signet" | "regtest",
 *   allowOnion?: boolean,
 * }} [options]
 * @returns {{ valid: true, digest: string, merkleRoot: string, entryCount: number } | { valid: false, errors: string[] }}
 */
export function validateCatalog(catalog, options = {}) {
  const errors = [];
  if (!catalog || typeof catalog !== "object" || Array.isArray(catalog)) {
    return { valid: false, errors: ["Catalog must be a plain object"] };
  }

  for (const key of Object.keys(catalog)) {
    if (!ALLOWED_CATALOG_KEYS.has(key)) {
      errors.push(`Unknown catalog top-level key rejected: "${key}"`);
    }
  }

  if (catalog.version !== CATALOG_VERSION_V1) {
    errors.push(`Catalog version must be ${CATALOG_VERSION_V1} (got ${catalog.version})`);
  }
  if (!isValidCompressedPubkeyHex(catalog.merchant_pubkey)) {
    errors.push("merchant_pubkey must be a valid 33-byte compressed secp256k1 pubkey hex");
  }

  let canonicalOrigin = null;
  try {
    canonicalOrigin = validateOriginUrl(catalog.origin, {
      allowOnion: Boolean(options.allowOnion),
    }).origin;
    if (canonicalOrigin !== catalog.origin) {
      errors.push(`origin must be canonical ("${canonicalOrigin}")`);
    }
    if (options.expectedOrigin !== undefined) {
      const exp = validateOriginUrl(options.expectedOrigin, {
        allowOnion: Boolean(options.allowOnion),
      }).origin;
      if (canonicalOrigin !== exp) {
        errors.push(`Catalog origin "${canonicalOrigin}" does not match expectedOrigin "${exp}"`);
      }
    }
  } catch (err) {
    errors.push(`Invalid origin: ${err.message}`);
  }

  let revision = 0n;
  try {
    revision = parseExactBigInt(catalog.revision, { min: 1n, max: MAX_U64, name: "revision" });
  } catch (err) {
    errors.push(err.message);
  }

  let issuedAt = 0n;
  let expiresAt = 0n;
  try {
    issuedAt = parseExactBigInt(catalog.issued_at_unix, {
      min: 1n,
      max: MAX_U64,
      name: "issued_at_unix",
    });
  } catch (err) {
    errors.push(err.message);
  }
  try {
    expiresAt = parseExactBigInt(catalog.expires_at_unix, {
      min: 1n,
      max: MAX_U64,
      name: "expires_at_unix",
    });
  } catch (err) {
    errors.push(err.message);
  }

  if (issuedAt > 0n && expiresAt > 0n) {
    if (expiresAt <= issuedAt) {
      errors.push("Catalog expires_at_unix must be strictly greater than issued_at_unix");
    } else if (expiresAt - issuedAt > DISCOVERY_MAX_MANIFEST_TTL_SECS) {
      errors.push(
        `Catalog TTL exceeds DISCOVERY_MAX_MANIFEST_TTL_SECS (${DISCOVERY_MAX_MANIFEST_TTL_SECS}s)`,
      );
    }
  }

  if (options.nowUnix !== undefined && issuedAt > 0n && expiresAt > 0n) {
    try {
      const now = parseExactBigInt(options.nowUnix, { min: 0n, max: MAX_U64, name: "nowUnix" });
      if (issuedAt > now + MAX_CLOCK_SKEW_SECS) {
        errors.push(`Catalog issued_at_unix (${issuedAt}) exceeds future clock skew (+300s)`);
      }
      if (now >= expiresAt) {
        errors.push(`Catalog expired: nowUnix (${now}) >= expires_at_unix (${expiresAt})`);
      }
    } catch (err) {
      errors.push(err.message);
    }
  }

  if (typeof catalog.network !== "string" || !VALID_NETWORKS.includes(catalog.network)) {
    errors.push(`Unsupported catalog network: ${catalog.network}`);
  } else if (options.expectedNetwork !== undefined && catalog.network !== options.expectedNetwork) {
    errors.push(
      `Cross-network catalog mismatch: got "${catalog.network}", expected "${options.expectedNetwork}"`,
    );
  }

  if (!isCanonicalLowerHex(catalog.prev_manifest_digest, 32)) {
    errors.push("prev_manifest_digest must be a 64-char lowercase hex SHA-256 digest");
  } else if (revision === 1n && catalog.prev_manifest_digest !== EMPTY_MERKLE_ROOT) {
    errors.push("prev_manifest_digest must be all zeros when revision == 1");
  } else if (revision > 1n && catalog.prev_manifest_digest === EMPTY_MERKLE_ROOT) {
    errors.push("prev_manifest_digest must be non-zero when revision > 1");
  }

  if (catalog.name !== undefined) {
    if (
      typeof catalog.name !== "string" ||
      catalog.name.length === 0 ||
      catalog.name.length > 128 ||
      hasControlChars(catalog.name) ||
      !isAscii(catalog.name)
    ) {
      errors.push("name must be 1..=128 printable ASCII chars");
    }
  }

  if (!Array.isArray(catalog.entries)) {
    errors.push("entries must be an array");
  } else {
    if (
      !Number.isInteger(catalog.entry_count) ||
      catalog.entry_count !== catalog.entries.length
    ) {
      errors.push(
        `entry_count (${catalog.entry_count}) must exactly match entries.length (${catalog.entries.length})`,
      );
    }
    if (catalog.entries.length > MAX_WITNESS_PREFIX_ENTRIES) {
      errors.push(
        `entries.length (${catalog.entries.length}) exceeds MAX_WITNESS_PREFIX_ENTRIES (${MAX_WITNESS_PREFIX_ENTRIES})`,
      );
    }

    const seenCompositeKeys = new Set();
    for (let i = 0; i < catalog.entries.length; i++) {
      const entry = catalog.entries[i];
      const check = validateListing(entry, {
        nowUnix: options.nowUnix,
        expectedNetwork: VALID_NETWORKS.includes(catalog.network) ? catalog.network : undefined,
      });
      if (!check.valid) {
        for (const e of check.errors) {
          errors.push(`entries[${i}]: ${e}`);
        }
      } else {
        const compositeKey = `${entry.seller_pubkey}::${entry.listing_id}`;
        if (seenCompositeKeys.has(compositeKey)) {
          errors.push(`Duplicate (seller_pubkey, listing_id) in catalog: ${compositeKey}`);
        }
        seenCompositeKeys.add(compositeKey);
      }
    }

    if (!isCanonicalLowerHex(catalog.catalog_merkle_root, 32)) {
      errors.push("catalog_merkle_root must be a 64-char lowercase hex SHA-256 digest");
    } else if (errors.length === 0) {
      const recomputedRoot = computeCatalogMerkleRoot(catalog.entries);
      if (!constantTimeEqual(recomputedRoot, catalog.catalog_merkle_root)) {
        errors.push("catalog_merkle_root does not match recomputed RFC 9162 Merkle root");
      }
    }
  }

  if (errors.length > 0) {
    return { valid: false, errors };
  }

  let digest;
  try {
    digest = computeCatalogDigest(catalog);
  } catch (err) {
    return { valid: false, errors: [err.message] };
  }

  return {
    valid: true,
    digest,
    merkleRoot: catalog.catalog_merkle_root,
    entryCount: catalog.entries.length,
  };
}
