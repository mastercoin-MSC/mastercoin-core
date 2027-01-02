/**
 * Privacy-first, content-addressed media & `.mclisting` offline bundle module
 * for Mastercoin Commerce / Freebay listings.
 *
 * Designed for mixnet (Nym/Sphinx), I2P, Tor `.onion`, and air-gapped
 * `.mclisting` bundle workflows:
 * - Exact parity with `SignedFreebayListing` bounds (`MAX_LISTING_MEDIA_HASHES = 12`,
 *   `MAX_LISTING_TITLE_CHARS = 120`, `MAX_LISTING_SUMMARY_CHARS = 2048`).
 * - Strict image magic-byte & metadata/EXIF marker inspection (rejects SVG/HTML).
 * - Fixed-size bucket padding (64 KiB / 256 KiB / 1 MiB) to resist size fingerprinting.
 * - Authenticated AES-256-GCM encryption via Web Crypto API for Circle-Sealed (`FBP1`)
 *   and 1-to-1 (`MSCM1`) private listing photos with constant-time hash verification.
 * - Coarse timestamp quantization & randomized publish-jitter windows to resist
 *   timing correlation.
 *
 * Zero external dependencies. Pure ESM for Browser + Node.js >= 22.
 */

import {
  MAX_ATOMIC,
  MIN_ATOMIC,
  concatBytes,
  constantTimeEqual,
  sha256Bytes,
  sha256Hex,
  toBytes,
} from "./crypto.mjs";

export const MCLISTING_SCHEMA = "mastercoin.mclisting.v1";
export const MAX_LISTING_MEDIA_HASHES = 12;
export const MAX_LISTING_TITLE_CHARS = 120;
export const MAX_LISTING_SUMMARY_CHARS = 2048;
export const MAX_MEDIA_BLOB_BYTES = 4 * 1024 * 1024; // 4 MiB hard cap per photo
export const MAX_VIDEO_BLOB_BYTES = 25 * 1024 * 1024; // 25 MiB hard cap per short product clip
export const MAX_ALT_TEXT_CHARS = 200;
export const MAX_SPECS_COUNT = 24;
export const MAX_SPEC_KEY_CHARS = 48;
export const MAX_SPEC_VALUE_CHARS = 160;

export const ALLOWED_IMAGE_MIMES = Object.freeze([
  "image/webp",
  "image/jpeg",
  "image/png",
]);

export const ALLOWED_VIDEO_MIMES = Object.freeze([
  "video/webm",
  "video/mp4",
]);

export const ALLOWED_MEDIA_MIMES = Object.freeze([
  ...ALLOWED_IMAGE_MIMES,
  ...ALLOWED_VIDEO_MIMES,
]);

export const MEDIA_PADDING_BUCKETS = Object.freeze([
  65536,    // 64 KiB
  262144,   // 256 KiB
  1048576,  // 1 MiB
  4194304,  // 4 MiB (for encrypted short video clips)
]);

export const PRIVACY_TIERS = Object.freeze([
  "public_clearnet",
  "public_tor",
  "circle_sealed_fbp1",
  "direct_mscm1",
]);

export const TRANSPORT_MODES = Object.freeze([
  "clearnet_https",
  "tor_onion",
  "i2p",
  "mixnet_sphinx",
  "airgapped_bundle",
]);

export const SETTLEMENT_MODES = Object.freeze([
  "buy_it_now",
  "escrow_2of3",
  "atomic_digital_download",
  "milestone_service",
  "english_auction",
]);

export const RUNTIME_SURFACES = Object.freeze([
  "mastercoin_qt",
  "mastercoin_desktop",
  "cli_freebay",
  "browser_tor_onion",
  "browser_localhost",
  "browser_clearnet",
]);

const PAD_MAGIC = new Uint8Array([0x4d, 0x43, 0x4d, 0x50]); // "MCMP"
const PAD_VERSION = 1;
const PAD_HEADER_LEN = 9; // 4B magic + 1B version + 4B u32BE payloadLen
const AAD_DOMAIN = "Mastercoin:ListingMedia:v1\0";
const LOWER_HEX_64_RE = /^[0-9a-f]{64}$/;
const LOWER_HEX_24_RE = /^[0-9a-f]{24}$/;
const CANONICAL_DEC_RE = /^(?:0|[1-9][0-9]*)$/;
const ZIP3_RE = /^[0-9]{3}$/;
const GEOHASH_RE = /^[0-9bcdefghjkmnpqrstuvwxyz]{1,12}$/;

/**
 * Constant-time equality for Uint8Array buffers.
 * @param {Uint8Array} a
 * @param {Uint8Array} b
 * @returns {boolean}
 */
function ctBytesEqual(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array)) return false;
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

/**
 * Encode Uint8Array to standard Base64 without Node-only Buffer dependency.
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function bytesToBase64(bytes) {
  if (!(bytes instanceof Uint8Array)) {
    throw new TypeError("bytesToBase64 expects Uint8Array");
  }
  if (typeof Buffer !== "undefined") {
    return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString("base64");
  }
  let bin = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

/**
 * Decode strict Base64 string to Uint8Array.
 * @param {string} b64
 * @returns {Uint8Array}
 */
export function base64ToBytes(b64) {
  if (typeof b64 !== "string" || b64.length === 0) {
    throw new TypeError("base64ToBytes expects non-empty string");
  }
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(b64) || b64.length % 4 !== 0) {
    throw new Error("Invalid base64 encoding");
  }
  if (typeof Buffer !== "undefined") {
    const buf = Buffer.from(b64, "base64");
    return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  }
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

/**
 * Convert Uint8Array to lowercase hex.
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

/**
 * Convert lowercase/uppercase hex string to Uint8Array.
 * @param {string} hex
 * @returns {Uint8Array}
 */
export function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length === 0 || hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Detect image or short-video MIME type strictly from binary magic headers.
 * Never trusts file extensions. Explicitly rejects SVG/HTML/unknown payloads.
 * @param {Uint8Array} bytes
 * @returns {"image/webp" | "image/jpeg" | "image/png" | "video/webm" | "video/mp4" | null}
 */
export function detectMediaMime(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length < 12) return null;
  // WebP: "RIFF" <4B size> "WEBP"
  if (
    bytes[0] === 0x52 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x46 &&
    bytes[8] === 0x57 && bytes[9] === 0x45 && bytes[10] === 0x42 && bytes[11] === 0x50
  ) {
    return "image/webp";
  }
  // JPEG: FF D8 FF
  if (bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return "image/jpeg";
  }
  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (
    bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47 &&
    bytes[4] === 0x0d && bytes[5] === 0x0a && bytes[6] === 0x1a && bytes[7] === 0x0a
  ) {
    return "image/png";
  }
  // WebM (EBML header: 1A 45 DF A3)
  if (bytes[0] === 0x1a && bytes[1] === 0x45 && bytes[2] === 0xdf && bytes[3] === 0xa3) {
    return "video/webm";
  }
  // MP4 / ISO BMFF: [4B box size][4B "ftyp"]
  if (bytes[4] === 0x66 && bytes[5] === 0x74 && bytes[6] === 0x79 && bytes[7] === 0x70) {
    return "video/mp4";
  }
  return null;
}

/**
 * Compatibility alias returning only allowed image MIMEs (WebP/JPEG/PNG).
 * @param {Uint8Array} bytes
 * @returns {"image/webp" | "image/jpeg" | "image/png" | null}
 */
export function detectImageMime(bytes) {
  const mime = detectMediaMime(bytes);
  return ALLOWED_IMAGE_MIMES.includes(mime) ? mime : null;
}

/**
 * Scan binary buffer for a 4-byte ASCII sequence (used for MP4 container metadata atoms).
 * @param {Uint8Array} bytes
 * @param {number[]} seq
 * @returns {boolean}
 */
function containsByteSeq(bytes, seq) {
  const limit = bytes.length - seq.length;
  outer: for (let i = 0; i <= limit; i++) {
    for (let j = 0; j < seq.length; j++) {
      if (bytes[i + j] !== seq[j]) continue outer;
    }
    return true;
  }
  return false;
}

/**
 * Inspect image or short-video bytes for strict MIME validity, size bounds,
 * and residual EXIF / GPS / XMP / ICC / container metadata markers.
 *
 * @param {Uint8Array} bytes
 * @param {string} [declaredMime]
 * @returns {{
 *   safe: boolean,
 *   mime: string | null,
 *   mediaKind: "image" | "video" | null,
 *   byteLength: number,
 *   hasExifOrMetadata: boolean,
 *   detectedMarkers: string[],
 *   error: string | null,
 * }}
 */
export function inspectMediaSafety(bytes, declaredMime) {
  if (!(bytes instanceof Uint8Array) || bytes.length === 0) {
    return {
      safe: false,
      mime: null,
      mediaKind: null,
      byteLength: 0,
      hasExifOrMetadata: false,
      detectedMarkers: [],
      error: "Media bytes must be a non-empty Uint8Array",
    };
  }
  const detected = detectMediaMime(bytes);
  if (!detected) {
    return {
      safe: false,
      mime: null,
      mediaKind: null,
      byteLength: bytes.length,
      hasExifOrMetadata: false,
      detectedMarkers: [],
      error: "Unsupported or unsafe media format (only WebP, JPEG, PNG, WebM, MP4 allowed)",
    };
  }
  const mediaKind = ALLOWED_VIDEO_MIMES.includes(detected) ? "video" : "image";
  const maxBytes = mediaKind === "video" ? MAX_VIDEO_BLOB_BYTES : MAX_MEDIA_BLOB_BYTES;
  if (bytes.length > maxBytes) {
    return {
      safe: false,
      mime: detected,
      mediaKind,
      byteLength: bytes.length,
      hasExifOrMetadata: false,
      detectedMarkers: [],
      error: `Media exceeds ${mediaKind === "video" ? "MAX_VIDEO_BLOB_BYTES" : "MAX_MEDIA_BLOB_BYTES"} (${maxBytes})`,
    };
  }
  if (declaredMime && declaredMime !== detected) {
    return {
      safe: false,
      mime: detected,
      mediaKind,
      byteLength: bytes.length,
      hasExifOrMetadata: false,
      detectedMarkers: [],
      error: `Declared MIME (${declaredMime}) does not match magic bytes (${detected})`,
    };
  }

  const detectedMarkers = [];

  if (detected === "image/jpeg") {
    // Walk JPEG markers until SOS (0xFFDA) or EOI (0xFFD9)
    let pos = 2;
    while (pos + 3 < bytes.length) {
      if (bytes[pos] !== 0xff) break;
      while (pos < bytes.length && bytes[pos] === 0xff) pos++;
      if (pos >= bytes.length) break;
      const marker = bytes[pos++];
      if (marker === 0xda || marker === 0xd9) break; // SOS / EOI
      if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) continue;
      if (pos + 1 >= bytes.length) break;
      const segLen = (bytes[pos] << 8) | bytes[pos + 1];
      if (segLen < 2 || pos + segLen > bytes.length) break;
      if (marker === 0xe1) detectedMarkers.push("JPEG_APP1_EXIF_XMP");
      else if (marker === 0xe2) detectedMarkers.push("JPEG_APP2_ICC");
      else if (marker === 0xed) detectedMarkers.push("JPEG_APP13_IPTC");
      else if (marker === 0xfe) detectedMarkers.push("JPEG_COM");
      pos += segLen;
    }
  } else if (detected === "image/png") {
    // Walk PNG chunks: [4B len][4B type][data][4B crc]
    let pos = 8;
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    while (pos + 12 <= bytes.length) {
      const chunkLen = view.getUint32(pos, false);
      const type = String.fromCharCode(
        bytes[pos + 4],
        bytes[pos + 5],
        bytes[pos + 6],
        bytes[pos + 7]
      );
      if (type === "eXIf" || type === "tEXt" || type === "iTXt" || type === "zTXt" || type === "tIME" || type === "iCCP") {
        detectedMarkers.push(`PNG_${type}`);
      }
      if (type === "IEND") break;
      const next = pos + 12 + chunkLen;
      if (next <= pos || next > bytes.length) break;
      pos = next;
    }
  } else if (detected === "image/webp") {
    // Walk RIFF chunks after 12-byte header
    let pos = 12;
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    while (pos + 8 <= bytes.length) {
      const fourcc = String.fromCharCode(
        bytes[pos],
        bytes[pos + 1],
        bytes[pos + 2],
        bytes[pos + 3]
      );
      const chunkLen = view.getUint32(pos + 4, true);
      if (fourcc === "EXIF" || fourcc === "XMP " || fourcc === "ICCP") {
        detectedMarkers.push(`WEBP_${fourcc.trim()}`);
      }
      const padded = chunkLen + (chunkLen & 1);
      const next = pos + 8 + padded;
      if (next <= pos || next > bytes.length) break;
      pos = next;
    }
  } else if (detected === "video/mp4") {
    // Detect ISO BMFF user-data / GPS / metadata atoms (`udta`, `meta`, `©xyz`)
    if (containsByteSeq(bytes, [0x75, 0x64, 0x74, 0x61])) detectedMarkers.push("MP4_UDTA");
    if (containsByteSeq(bytes, [0x6d, 0x65, 0x74, 0x61])) detectedMarkers.push("MP4_META");
    if (containsByteSeq(bytes, [0xa9, 0x78, 0x79, 0x7a])) detectedMarkers.push("MP4_GPS_XYZ");
  } else if (detected === "video/webm") {
    // Detect Matroska/WebM Tags element ID (0x12 0x54 0xC3 0x67)
    if (containsByteSeq(bytes, [0x12, 0x54, 0xc3, 0x67])) detectedMarkers.push("WEBM_TAGS");
  }

  return {
    safe: true,
    mime: detected,
    mediaKind,
    byteLength: bytes.length,
    hasExifOrMetadata: detectedMarkers.length > 0,
    detectedMarkers,
    error: null,
  };
}

/**
 * Pad raw bytes to a fixed bucket size (or exact multiple of bucketBytes)
 * to prevent traffic-analysis / storage size fingerprinting.
 *
 * Frame layout: [4B "MCMP"][1B version=1][4B u32BE payloadLen][payload][random pad]
 *
 * @param {Uint8Array} bytes
 * @param {number} [bucketBytes=65536]
 * @returns {Uint8Array}
 */
export function padToBucket(bytes, bucketBytes = 65536) {
  if (!(bytes instanceof Uint8Array)) {
    throw new TypeError("padToBucket expects Uint8Array");
  }
  if (!MEDIA_PADDING_BUCKETS.includes(bucketBytes)) {
    throw new Error(`Unsupported bucketBytes (${bucketBytes}); allowed: ${MEDIA_PADDING_BUCKETS.join(", ")}`);
  }
  if (bytes.length > MAX_VIDEO_BLOB_BYTES) {
    throw new Error(`Payload exceeds MAX_VIDEO_BLOB_BYTES (${MAX_VIDEO_BLOB_BYTES})`);
  }
  const minNeeded = PAD_HEADER_LEN + bytes.length;
  const totalLen = Math.ceil(minNeeded / bucketBytes) * bucketBytes;
  const out = new Uint8Array(totalLen);
  out.set(PAD_MAGIC, 0);
  out[4] = PAD_VERSION;
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  view.setUint32(5, bytes.length, false);
  out.set(bytes, PAD_HEADER_LEN);

  // Fill padding tail with CSPRNG bytes when available (Web Crypto in Browser/Node 22)
  const padStart = PAD_HEADER_LEN + bytes.length;
  const padLen = totalLen - padStart;
  if (padLen > 0 && globalThis.crypto && typeof globalThis.crypto.getRandomValues === "function") {
    // getRandomValues has a 65536-byte per-call quota
    for (let offset = 0; offset < padLen; offset += 65536) {
      const sliceLen = Math.min(65536, padLen - offset);
      globalThis.crypto.getRandomValues(out.subarray(padStart + offset, padStart + offset + sliceLen));
    }
  }
  return out;
}

/**
 * Unpad a fixed-bucket padded media frame. Fail-closed on any header/length mismatch.
 * @param {Uint8Array} paddedBytes
 * @returns {Uint8Array}
 */
export function unpadFromBucket(paddedBytes) {
  if (!(paddedBytes instanceof Uint8Array) || paddedBytes.length < PAD_HEADER_LEN) {
    throw new Error("Padded media frame too short");
  }
  if (!ctBytesEqual(paddedBytes.subarray(0, 4), PAD_MAGIC)) {
    throw new Error("Invalid MCMP padding magic");
  }
  if (paddedBytes[4] !== PAD_VERSION) {
    throw new Error(`Unsupported MCMP padding version: ${paddedBytes[4]}`);
  }
  const view = new DataView(paddedBytes.buffer, paddedBytes.byteOffset, paddedBytes.byteLength);
  const payloadLen = view.getUint32(5, false);
  if (payloadLen > MAX_VIDEO_BLOB_BYTES || PAD_HEADER_LEN + payloadLen > paddedBytes.length) {
    throw new Error("Invalid MCMP payload length");
  }
  return paddedBytes.slice(PAD_HEADER_LEN, PAD_HEADER_LEN + payloadLen);
}

/**
 * Generate a fresh 32-byte AES-256 symmetric key (for Circle-Sealed `FBP1` or 1-to-1 `MSCM1` media).
 * @returns {Uint8Array}
 */
export function generateMediaKey() {
  const key = new Uint8Array(32);
  globalThis.crypto.getRandomValues(key);
  return key;
}

/**
 * Build canonical AAD bytes binding encryption to privacy tier, bucket size, and MIME.
 * @param {string} privacyTier
 * @param {number} bucketBytes
 * @param {string} mime
 * @returns {Uint8Array}
 */
function buildMediaAad(privacyTier, bucketBytes, mime) {
  return toBytes(`${AAD_DOMAIN}${privacyTier}|${bucketBytes}|${mime}`);
}

/**
 * Encrypt media bytes with AES-256-GCM (optionally padded to a fixed bucket first).
 *
 * @param {Uint8Array} rawBytes
 * @param {Uint8Array} keyBytes 32-byte key
 * @param {{
 *   mime: string,
 *   privacyTier?: "circle_sealed_fbp1" | "direct_mscm1",
 *   bucketBytes?: number,
 * }} opts
 * @returns {Promise<{
 *   version: 1,
 *   alg: "AES-256-GCM",
 *   privacyTier: string,
 *   mime: string,
 *   bucketBytes: number,
 *   ivHex: string,
 *   ciphertextBase64: string,
 *   ciphertextSha256: string,
 *   plaintextSha256: string,
 *   ciphertextBytes: number,
 * }>}
 */
export async function encryptMediaBlob(rawBytes, keyBytes, opts) {
  if (!(rawBytes instanceof Uint8Array) || rawBytes.length === 0) {
    throw new Error("rawBytes must be a non-empty Uint8Array");
  }
  if (!(keyBytes instanceof Uint8Array) || keyBytes.length !== 32) {
    throw new Error("keyBytes must be a 32-byte Uint8Array");
  }
  const mime = opts?.mime;
  if (!ALLOWED_MEDIA_MIMES.includes(mime)) {
    throw new Error(`Unsupported MIME: ${mime}`);
  }
  const privacyTier = opts?.privacyTier || "circle_sealed_fbp1";
  if (privacyTier !== "circle_sealed_fbp1" && privacyTier !== "direct_mscm1") {
    throw new Error(`Invalid encrypted privacyTier: ${privacyTier}`);
  }
  const bucketBytes = opts?.bucketBytes ?? 65536;
  if (bucketBytes !== 0 && !MEDIA_PADDING_BUCKETS.includes(bucketBytes)) {
    throw new Error(`Unsupported bucketBytes: ${bucketBytes}`);
  }

  const safety = inspectMediaSafety(rawBytes, mime);
  if (!safety.safe) {
    throw new Error(safety.error);
  }

  const plaintextSha256 = sha256Hex(rawBytes);
  const toEncrypt = bucketBytes > 0 ? padToBucket(rawBytes, bucketBytes) : rawBytes;
  const iv = new Uint8Array(12);
  globalThis.crypto.getRandomValues(iv);
  const aad = buildMediaAad(privacyTier, bucketBytes, mime);

  const cryptoKey = await globalThis.crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "AES-GCM" },
    false,
    ["encrypt"]
  );
  const ctBuf = await globalThis.crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
    cryptoKey,
    toEncrypt
  );
  const ctBytes = new Uint8Array(ctBuf);
  const ciphertextSha256 = sha256Hex(ctBytes);

  return {
    version: 1,
    alg: "AES-256-GCM",
    privacyTier,
    mime,
    bucketBytes,
    ivHex: bytesToHex(iv),
    ciphertextBase64: bytesToBase64(ctBytes),
    ciphertextSha256,
    plaintextSha256,
    ciphertextBytes: ctBytes.length,
  };
}

/**
 * Decrypt and verify an AES-256-GCM encrypted media envelope.
 * Fail-closed: verifies `ciphertextSha256`, AEAD tag + AAD, bucket framing,
 * `plaintextSha256`, and image magic bytes before returning bytes.
 *
 * @param {object} envelope
 * @param {Uint8Array} keyBytes 32-byte key
 * @returns {Promise<{ bytes: Uint8Array, mime: string, plaintextSha256: string, ciphertextSha256: string }>}
 */
export async function decryptMediaBlob(envelope, keyBytes) {
  if (!envelope || typeof envelope !== "object") {
    throw new Error("Invalid media envelope");
  }
  if (!(keyBytes instanceof Uint8Array) || keyBytes.length !== 32) {
    throw new Error("keyBytes must be a 32-byte Uint8Array");
  }
  if (envelope.version !== 1 || envelope.alg !== "AES-256-GCM") {
    throw new Error("Unsupported media envelope version or algorithm");
  }
  if (!ALLOWED_MEDIA_MIMES.includes(envelope.mime)) {
    throw new Error(`Unsupported MIME in envelope: ${envelope.mime}`);
  }
  if (!LOWER_HEX_24_RE.test(envelope.ivHex || "")) {
    throw new Error("Invalid 12-byte ivHex");
  }
  if (!LOWER_HEX_64_RE.test(envelope.ciphertextSha256 || "")) {
    throw new Error("Invalid ciphertextSha256");
  }
  if (!LOWER_HEX_64_RE.test(envelope.plaintextSha256 || "")) {
    throw new Error("Invalid plaintextSha256");
  }
  const bucketBytes = envelope.bucketBytes;
  if (bucketBytes !== 0 && !MEDIA_PADDING_BUCKETS.includes(bucketBytes)) {
    throw new Error(`Invalid bucketBytes: ${bucketBytes}`);
  }

  const ctBytes = base64ToBytes(envelope.ciphertextBase64);
  const actualCtHash = sha256Hex(ctBytes);
  if (!constantTimeEqual(actualCtHash, envelope.ciphertextSha256)) {
    throw new Error("Ciphertext SHA-256 mismatch (tampered mirror blob)");
  }

  const iv = hexToBytes(envelope.ivHex);
  const aad = buildMediaAad(envelope.privacyTier, bucketBytes, envelope.mime);
  const cryptoKey = await globalThis.crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "AES-GCM" },
    false,
    ["decrypt"]
  );
  const ptBuf = await globalThis.crypto.subtle.decrypt(
    { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
    cryptoKey,
    ctBytes
  );
  const ptRaw = new Uint8Array(ptBuf);
  const unpadded = bucketBytes > 0 ? unpadFromBucket(ptRaw) : ptRaw;

  const actualPtHash = sha256Hex(unpadded);
  if (!constantTimeEqual(actualPtHash, envelope.plaintextSha256)) {
    throw new Error("Plaintext SHA-256 mismatch after decryption");
  }

  const safety = inspectMediaSafety(unpadded, envelope.mime);
  if (!safety.safe) {
    throw new Error(`Decrypted media failed safety check: ${safety.error}`);
  }

  return {
    bytes: unpadded,
    mime: envelope.mime,
    plaintextSha256: actualPtHash,
    ciphertextSha256: actualCtHash,
  };
}

/**
 * Verify a downloaded public media blob against its signed SHA-256 commitment
 * and MIME magic header before rendering in a buyer UI.
 *
 * @param {Uint8Array} bytes
 * @param {string} expectedSha256
 * @param {string} [expectedMime]
 * @returns {{ ok: boolean, sha256: string, mime: string | null, hasExifOrMetadata: boolean, error: string | null }}
 */
export function verifyMediaBytes(bytes, expectedSha256, expectedMime) {
  if (!LOWER_HEX_64_RE.test(expectedSha256 || "")) {
    return {
      ok: false,
      sha256: "",
      mime: null,
      hasExifOrMetadata: false,
      error: "expectedSha256 must be 64 lowercase hex chars",
    };
  }
  const safety = inspectMediaSafety(bytes, expectedMime);
  if (!safety.safe) {
    return {
      ok: false,
      sha256: "",
      mime: safety.mime,
      hasExifOrMetadata: safety.hasExifOrMetadata,
      error: safety.error,
    };
  }
  const actual = sha256Hex(bytes);
  if (!constantTimeEqual(actual, expectedSha256)) {
    return {
      ok: false,
      sha256: actual,
      mime: safety.mime,
      hasExifOrMetadata: safety.hasExifOrMetadata,
      error: "Media SHA-256 mismatch (mirror tampered with photo)",
    };
  }
  return {
    ok: true,
    sha256: actual,
    mime: safety.mime,
    hasExifOrMetadata: safety.hasExifOrMetadata,
    error: null,
  };
}

/**
 * Quantize a UNIX timestamp (seconds) down to a coarse bucket (e.g., 3600s = 1h)
 * to resist exact-second authoring correlation.
 *
 * @param {number} unixSec
 * @param {number} [bucketSec=3600]
 * @returns {number}
 */
export function quantizeTimestamp(unixSec, bucketSec = 3600) {
  if (!Number.isSafeInteger(unixSec) || unixSec < 0) {
    throw new Error("unixSec must be a non-negative safe integer");
  }
  if (!Number.isSafeInteger(bucketSec) || bucketSec < 60 || bucketSec > 86400) {
    throw new Error("bucketSec must be between 60 and 86400");
  }
  return Math.floor(unixSec / bucketSec) * bucketSec;
}

/**
 * Generate a randomized publish-jitter delay window (seconds) using CSPRNG
 * so sellers do not broadcast the exact moment they click publish.
 *
 * @param {number} nowSec
 * @param {number} [minDelaySec=300]
 * @param {number} [maxDelaySec=3600]
 * @returns {{ delaySec: number, releaseAfterUnix: number }}
 */
export function createPublishJitterWindow(nowSec, minDelaySec = 300, maxDelaySec = 3600) {
  if (!Number.isSafeInteger(nowSec) || nowSec < 0) {
    throw new Error("nowSec must be a non-negative safe integer");
  }
  if (!Number.isSafeInteger(minDelaySec) || !Number.isSafeInteger(maxDelaySec) || minDelaySec < 0 || maxDelaySec < minDelaySec) {
    throw new Error("Invalid minDelaySec/maxDelaySec bounds");
  }
  const span = maxDelaySec - minDelaySec;
  let offset = 0;
  if (span > 0) {
    const rnd = new Uint32Array(1);
    globalThis.crypto.getRandomValues(rnd);
    offset = rnd[0] % (span + 1);
  }
  const delaySec = minDelaySec + offset;
  return {
    delaySec,
    releaseAfterUnix: nowSec + delaySec,
  };
}

/**
 * Parse and validate canonical atomic price string as exact BigInt.
 * @param {string | bigint} value
 * @returns {string}
 */
function parseCanonicalAtomic(value) {
  const s = typeof value === "bigint" ? value.toString() : String(value ?? "");
  if (!CANONICAL_DEC_RE.test(s)) {
    throw new Error("priceAtomic must be a canonical non-negative integer string");
  }
  const bi = BigInt(s);
  if (bi < MIN_ATOMIC || bi > MAX_ATOMIC) {
    throw new Error(`priceAtomic must be in ${MIN_ATOMIC}..=${MAX_ATOMIC}`);
  }
  return s;
}

/**
 * Compute deterministic digest for a `.mclisting` bundle payload.
 * @param {object} bundle
 * @returns {string}
 */
export function computeMclistingBundleHash(bundle) {
  const canonical = JSON.stringify({
    schema: bundle.schema,
    listing: bundle.listing,
    privacy: bundle.privacy,
    media_sha256s: bundle.media_sha256s,
    mediaManifest: bundle.mediaManifest.map((m) => ({
      index: m.index,
      role: m.role,
      alt: m.alt,
      mime: m.mime,
      sha256: m.sha256,
      encrypted: m.encrypted,
      bucketBytes: m.bucketBytes,
    })),
  });
  return sha256Hex(concatBytes("Mastercoin:McListingBundle:v1\0", canonical));
}

/**
 * Build a portable, self-authenticating `.mclisting` offline bundle suitable
 * for Mixnet (Nym/Sphinx), I2P, Tor `.onion`, or air-gapped transfer.
 *
 * @param {{
 *   title: string,
 *   summary: string,
 *   category: string,
 *   condition?: string,
 *   priceAtomic: string | bigint,
 *   assetSymbol?: string,
 *   assetId?: number,
 *   settlementMode?: string,
 *   zip3?: string,
 *   geohashPrefix?: string,
 *   dcanRecordRef?: string | null,
 *   specs?: Array<{ key: string, value: string }>,
 *   privacyTier?: "public_tor" | "circle_sealed_fbp1" | "direct_mscm1",
 *   transport?: "mixnet_sphinx" | "i2p" | "tor_onion" | "airgapped_bundle",
 *   paddingBucketBytes?: number,
 *   coarseTimestampSec?: number,
 *   publishJitterSec?: number,
 *   mediaItems: Array<{
 *     bytes: Uint8Array,
 *     mime: string,
 *     alt?: string,
 *     role?: "cover" | "gallery",
 *   }>,
 *   encryptionKey?: Uint8Array,
 *   allowUnstrippedExif?: boolean,
 * }} draft
 * @returns {Promise<object>}
 */
export async function buildMclistingBundle(draft) {
  if (!draft || typeof draft !== "object") {
    throw new Error("draft is required");
  }
  const title = String(draft.title ?? "").trim();
  if (title.length === 0 || [...title].length > MAX_LISTING_TITLE_CHARS || /[\r\n]/.test(title)) {
    throw new Error(`title must be single-line and 1..=${MAX_LISTING_TITLE_CHARS} chars`);
  }
  const summary = String(draft.summary ?? "").trim();
  if (summary.length === 0 || [...summary].length > MAX_LISTING_SUMMARY_CHARS) {
    throw new Error(`summary must be 1..=${MAX_LISTING_SUMMARY_CHARS} chars`);
  }
  const category = String(draft.category ?? "general").trim();
  const condition = String(draft.condition ?? "used_good").trim();
  const priceAtomic = parseCanonicalAtomic(draft.priceAtomic);
  const assetSymbol = String(draft.assetSymbol ?? "BTC").trim().toUpperCase();
  const assetId = draft.assetId ?? 0;
  const settlementMode = draft.settlementMode ?? "escrow_2of3";
  if (!SETTLEMENT_MODES.includes(settlementMode)) {
    throw new Error(`Unsupported settlementMode: ${settlementMode}`);
  }

  const zip3 = draft.zip3 ? String(draft.zip3).trim() : "";
  if (zip3 && !ZIP3_RE.test(zip3)) {
    throw new Error("zip3 must be 3 ASCII digits (zero-PII coarse region)");
  }
  const geohashPrefix = draft.geohashPrefix ? String(draft.geohashPrefix).trim().toLowerCase() : "";
  if (geohashPrefix && !GEOHASH_RE.test(geohashPrefix)) {
    throw new Error("geohashPrefix must be 1..12 valid base32 geohash chars");
  }

  const specs = Array.isArray(draft.specs) ? draft.specs : [];
  if (specs.length > MAX_SPECS_COUNT) {
    throw new Error(`specs count exceeds MAX_SPECS_COUNT (${MAX_SPECS_COUNT})`);
  }
  const cleanSpecs = specs.map((entry, idx) => {
    const k = String(entry?.key ?? "").trim();
    const v = String(entry?.value ?? "").trim();
    if (!k || k.length > MAX_SPEC_KEY_CHARS || !v || v.length > MAX_SPEC_VALUE_CHARS) {
      throw new Error(`Invalid spec entry at index ${idx}`);
    }
    return { key: k, value: v };
  });

  const privacyTier = draft.privacyTier ?? "public_tor";
  if (!PRIVACY_TIERS.includes(privacyTier)) {
    throw new Error(`Unsupported privacyTier: ${privacyTier}`);
  }
  const transport = draft.transport ?? "mixnet_sphinx";
  if (!TRANSPORT_MODES.includes(transport)) {
    throw new Error(`Unsupported transport: ${transport}`);
  }
  const isEncrypted = privacyTier === "circle_sealed_fbp1" || privacyTier === "direct_mscm1";
  const paddingBucketBytes = isEncrypted ? (draft.paddingBucketBytes ?? 65536) : 0;
  if (isEncrypted && paddingBucketBytes !== 0 && !MEDIA_PADDING_BUCKETS.includes(paddingBucketBytes)) {
    throw new Error(`Unsupported paddingBucketBytes: ${paddingBucketBytes}`);
  }
  if (isEncrypted && (!(draft.encryptionKey instanceof Uint8Array) || draft.encryptionKey.length !== 32)) {
    throw new Error("32-byte encryptionKey is required for encrypted privacy tiers");
  }

  const mediaItems = Array.isArray(draft.mediaItems) ? draft.mediaItems : [];
  if (mediaItems.length > MAX_LISTING_MEDIA_HASHES) {
    throw new Error(`mediaItems count (${mediaItems.length}) exceeds MAX_LISTING_MEDIA_HASHES (${MAX_LISTING_MEDIA_HASHES})`);
  }

  const media_sha256s = [];
  const mediaManifest = [];

  for (let i = 0; i < mediaItems.length; i++) {
    const item = mediaItems[i];
    const safety = inspectMediaSafety(item.bytes, item.mime);
    if (!safety.safe) {
      throw new Error(`mediaItems[${i}] rejected: ${safety.error}`);
    }
    if (safety.hasExifOrMetadata && !draft.allowUnstrippedExif) {
      throw new Error(
        `mediaItems[${i}] still contains metadata markers (${safety.detectedMarkers.join(", ")}); strip EXIF/GPS before bundling`
      );
    }
    const alt = String(item.alt ?? "").trim().slice(0, MAX_ALT_TEXT_CHARS);
    const role = i === 0 ? "cover" : (item.role === "cover" ? "cover" : "gallery");

    if (isEncrypted) {
      const envelope = await encryptMediaBlob(item.bytes, draft.encryptionKey, {
        mime: safety.mime,
        privacyTier,
        bucketBytes: paddingBucketBytes,
      });
      // For encrypted listings, `media_sha256s` commits to ciphertextSha256 so mirrors can address opaque blobs
      media_sha256s.push(envelope.ciphertextSha256);
      mediaManifest.push({
        index: i,
        role,
        alt,
        mime: safety.mime,
        sha256: envelope.ciphertextSha256,
        plaintextSha256: envelope.plaintextSha256,
        encrypted: true,
        bucketBytes: paddingBucketBytes,
        byteLength: envelope.ciphertextBytes,
        envelope,
      });
    } else {
      const hash = sha256Hex(item.bytes);
      media_sha256s.push(hash);
      mediaManifest.push({
        index: i,
        role,
        alt,
        mime: safety.mime,
        sha256: hash,
        encrypted: false,
        bucketBytes: 0,
        byteLength: item.bytes.length,
        dataBase64: bytesToBase64(item.bytes),
      });
    }
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const coarseTimestampSec = draft.coarseTimestampSec ?? quantizeTimestamp(nowSec, 3600);
  const publishJitterSec = draft.publishJitterSec ?? 0;

  const bundle = {
    schema: MCLISTING_SCHEMA,
    listing: {
      title,
      summary,
      category,
      condition,
      priceAtomic,
      assetSymbol,
      assetId,
      settlementMode,
      zip3,
      geohashPrefix,
      dcanRecordRef: draft.dcanRecordRef ? String(draft.dcanRecordRef).trim() : null,
      specs: cleanSpecs,
    },
    privacy: {
      tier: privacyTier,
      transport,
      exifStripped: !draft.allowUnstrippedExif,
      paddingBucketBytes,
      coarseTimestampSec,
      publishJitterSec,
    },
    media_sha256s,
    mediaManifest,
    bundleSha256: "",
  };
  bundle.bundleSha256 = computeMclistingBundleHash(bundle);
  return bundle;
}

/**
 * Verify a `.mclisting` bundle end-to-end (structure, bounds, bundle hash,
 * every embedded photo's SHA-256, EXIF-free hygiene, and optional AEAD decryption).
 *
 * @param {object} bundle
 * @param {{ decryptionKey?: Uint8Array, requireExifFree?: boolean }} [opts]
 * @returns {Promise<{
 *   ok: boolean,
 *   bundleSha256: string,
 *   decryptedCount: number,
 *   verifiedMediaCount: number,
 *   media: Array<{ index: number, role: string, alt: string, mime: string, sha256: string, locked: boolean, bytes: Uint8Array | null }>,
 *   errors: string[],
 * }>}
 */
export async function verifyMclistingBundle(bundle, opts = {}) {
  const errors = [];
  const mediaOut = [];
  let decryptedCount = 0;
  let verifiedMediaCount = 0;

  if (!bundle || typeof bundle !== "object" || bundle.schema !== MCLISTING_SCHEMA) {
    return {
      ok: false,
      bundleSha256: "",
      decryptedCount: 0,
      verifiedMediaCount: 0,
      media: [],
      errors: ["Invalid or unsupported .mclisting schema"],
    };
  }

  const expectedBundleHash = computeMclistingBundleHash(bundle);
  if (!constantTimeEqual(String(bundle.bundleSha256 || ""), expectedBundleHash)) {
    errors.push("bundleSha256 mismatch (bundle metadata was modified)");
  }

  if (!Array.isArray(bundle.media_sha256s) || !Array.isArray(bundle.mediaManifest)) {
    errors.push("media_sha256s and mediaManifest must be arrays");
    return { ok: false, bundleSha256: expectedBundleHash, decryptedCount: 0, verifiedMediaCount: 0, media: [], errors };
  }
  if (bundle.media_sha256s.length > MAX_LISTING_MEDIA_HASHES || bundle.mediaManifest.length !== bundle.media_sha256s.length) {
    errors.push("mediaManifest length mismatch or exceeds MAX_LISTING_MEDIA_HASHES");
  }

  try {
    parseCanonicalAtomic(bundle.listing?.priceAtomic);
  } catch (e) {
    errors.push(e.message);
  }

  const requireExifFree = opts.requireExifFree !== false;

  for (let i = 0; i < bundle.mediaManifest.length; i++) {
    const entry = bundle.mediaManifest[i];
    const committedHash = bundle.media_sha256s[i];
    if (!constantTimeEqual(String(entry.sha256 || ""), String(committedHash || ""))) {
      errors.push(`mediaManifest[${i}].sha256 does not match media_sha256s[${i}]`);
      continue;
    }

    if (entry.encrypted) {
      if (!entry.envelope) {
        errors.push(`mediaManifest[${i}] missing encrypted envelope`);
        continue;
      }
      if (!constantTimeEqual(String(entry.envelope.ciphertextSha256 || ""), committedHash)) {
        errors.push(`mediaManifest[${i}] ciphertextSha256 mismatch`);
        continue;
      }
      if (opts.decryptionKey instanceof Uint8Array) {
        try {
          const dec = await decryptMediaBlob(entry.envelope, opts.decryptionKey);
          if (requireExifFree) {
            const safety = inspectMediaSafety(dec.bytes, dec.mime);
            if (safety.hasExifOrMetadata) {
              errors.push(`mediaManifest[${i}] decrypted image contains residual metadata`);
              continue;
            }
          }
          decryptedCount++;
          verifiedMediaCount++;
          mediaOut.push({
            index: i,
            role: entry.role,
            alt: entry.alt || "",
            mime: dec.mime,
            sha256: committedHash,
            locked: false,
            bytes: dec.bytes,
          });
        } catch (err) {
          errors.push(`mediaManifest[${i}] decrypt failed: ${err.message}`);
        }
      } else {
        // Still verify ciphertext hash even while locked!
        try {
          const ctBytes = base64ToBytes(entry.envelope.ciphertextBase64);
          const actualCt = sha256Hex(ctBytes);
          if (!constantTimeEqual(actualCt, committedHash)) {
            errors.push(`mediaManifest[${i}] locked ciphertext hash mismatch`);
            continue;
          }
          verifiedMediaCount++;
          mediaOut.push({
            index: i,
            role: entry.role,
            alt: entry.alt || "",
            mime: entry.mime,
            sha256: committedHash,
            locked: true,
            bytes: null,
          });
        } catch (err) {
          errors.push(`mediaManifest[${i}] invalid ciphertext base64: ${err.message}`);
        }
      }
    } else {
      try {
        const raw = base64ToBytes(entry.dataBase64);
        const check = verifyMediaBytes(raw, committedHash, entry.mime);
        if (!check.ok) {
          errors.push(`mediaManifest[${i}] verification failed: ${check.error}`);
          continue;
        }
        if (requireExifFree && check.hasExifOrMetadata) {
          errors.push(`mediaManifest[${i}] contains unstripped EXIF/metadata`);
          continue;
        }
        verifiedMediaCount++;
        mediaOut.push({
          index: i,
          role: entry.role,
          alt: entry.alt || "",
          mime: check.mime,
          sha256: check.sha256,
          locked: false,
          bytes: raw,
        });
      } catch (err) {
        errors.push(`mediaManifest[${i}] invalid media base64: ${err.message}`);
      }
    }
  }

  return {
    ok: errors.length === 0,
    bundleSha256: expectedBundleHash,
    decryptedCount,
    verifiedMediaCount,
    media: mediaOut,
    errors,
  };
}

/**
 * Detect the active runtime surface from an optional location/env descriptor.
 * Defaults fail-closed to `browser_clearnet` when an untrusted browser origin is detected.
 *
 * @param {{
 *   nativeSurface?: "mastercoin_qt" | "mastercoin_desktop" | "cli_freebay",
 *   protocol?: string,
 *   hostname?: string,
 * }} [env]
 * @returns {"mastercoin_qt" | "mastercoin_desktop" | "cli_freebay" | "browser_tor_onion" | "browser_localhost" | "browser_clearnet"}
 */
export function detectRuntimeSurface(env = {}) {
  if (
    env.nativeSurface === "mastercoin_qt" ||
    env.nativeSurface === "mastercoin_desktop" ||
    env.nativeSurface === "cli_freebay"
  ) {
    return env.nativeSurface;
  }
  const protocol = String(env.protocol ?? globalThis.location?.protocol ?? "").toLowerCase();
  const hostname = String(env.hostname ?? globalThis.location?.hostname ?? "").toLowerCase();

  if (hostname.endsWith(".onion")) {
    return "browser_tor_onion";
  }
  if (
    protocol === "file:" ||
    hostname === "localhost" ||
    hostname === "127.0.0.1" ||
    hostname === "[::1]" ||
    hostname === "::1"
  ) {
    return "browser_localhost";
  }
  return "browser_clearnet";
}

/**
 * Return the exact fail-closed capability matrix for a runtime surface.
 *
 * Principle:
 * - Public commerce (`public_clearnet` + `clearnet_https`) works everywhere without
 *   compromise when the user is openly listing public goods.
 * - Any privacy tier or anonymity transport that a runtime cannot genuinely guarantee
 *   (e.g., Mixnet/I2P/Tor live publishing from a clearnet web browser) is HARD-CLOSED
 *   for live network publishing and redirected to Offline `.mclisting` Bundle Export
 *   for handoff to `mastercoin-qt`, `mastercoin-desktop`, or `mastercoin-freebay` CLI.
 *
 * @param {string} surface
 */
export function evaluateRuntimeCapabilities(surface) {
  if (!RUNTIME_SURFACES.includes(surface)) {
    throw new Error(`Unknown runtime surface: ${surface}`);
  }

  if (surface === "mastercoin_qt" || surface === "mastercoin_desktop" || surface === "cli_freebay") {
    return Object.freeze({
      surface,
      isNative: true,
      allowedLivePrivacyTiers: Object.freeze(["public_clearnet", "public_tor", "circle_sealed_fbp1", "direct_mscm1"]),
      allowedLiveTransports: Object.freeze(["clearnet_https", "tor_onion", "i2p", "mixnet_sphinx", "airgapped_bundle"]),
      canExportOfflineBundle: true,
      canSignL1Directly: surface === "mastercoin_qt" || surface === "mastercoin_desktop",
      warnings: Object.freeze([]),
    });
  }

  if (surface === "browser_tor_onion") {
    return Object.freeze({
      surface,
      isNative: false,
      allowedLivePrivacyTiers: Object.freeze(["public_clearnet", "public_tor", "circle_sealed_fbp1"]),
      allowedLiveTransports: Object.freeze(["tor_onion", "airgapped_bundle"]),
      canExportOfflineBundle: true,
      canSignL1Directly: false,
      warnings: Object.freeze([
        "Tor Browser supports .onion live publishing, but Mixnet (Nym/Sphinx), I2P, and 1-to-1 MSCM1 live publishing are locked to Offline .mclisting export for mastercoin-desktop or mastercoin-qt.",
      ]),
    });
  }

  if (surface === "browser_localhost") {
    return Object.freeze({
      surface,
      isNative: false,
      allowedLivePrivacyTiers: Object.freeze(["public_clearnet"]),
      allowedLiveTransports: Object.freeze(["clearnet_https", "airgapped_bundle"]),
      canExportOfflineBundle: true,
      canSignL1Directly: false,
      warnings: Object.freeze([
        "Local browser mode allows public commerce and Offline .mclisting bundle export. For Tor/I2P/Mixnet or encrypted private live publishing, hand off the .mclisting bundle to mastercoin-qt or mastercoin-desktop.",
      ]),
    });
  }

  // browser_clearnet — strictest fail-closed gating
  return Object.freeze({
    surface: "browser_clearnet",
    isNative: false,
    allowedLivePrivacyTiers: Object.freeze(["public_clearnet"]),
    allowedLiveTransports: Object.freeze(["clearnet_https", "airgapped_bundle"]),
    canExportOfflineBundle: true,
    canSignL1Directly: false,
    warnings: Object.freeze([
      "Clearnet browser cannot guarantee IP or metadata anonymity. Public commerce works normally, while Tor/I2P/Mixnet and encrypted private tiers are closed for live publish and locked to Offline .mclisting bundle export for mastercoin-qt or mastercoin-desktop.",
    ]),
  });
}

/**
 * Enforce fail-closed runtime privacy policy for a requested `(surface, privacyTier, transport, action)`.
 *
 * - `action === "export_bundle"` is always permitted across all surfaces (so users can
 *   draft/encrypt/scrub/pack portable `.mclisting` files anywhere and hand them to
 *   `mastercoin-qt` or `mastercoin-desktop`).
 * - `action === "live_publish"` is HARD-BLOCKED whenever `privacyTier` or `transport`
 *   would be compromised by `surface`.
 *
 * @param {{
 *   surface: string,
 *   privacyTier: string,
 *   transport: string,
 *   action?: "live_publish" | "export_bundle",
 * }} req
 * @returns {{
 *   allowed: boolean,
 *   effectiveAction: "live_publish" | "export_bundle" | "blocked",
 *   fallbackAction: "export_bundle" | null,
 *   recommendedRuntime: "mastercoin_qt" | "mastercoin_desktop" | null,
 *   reason: string | null,
 * }}
 */
export function enforceRuntimePrivacyPolicy(req) {
  const caps = evaluateRuntimeCapabilities(req.surface);
  const action = req.action ?? "live_publish";

  if (!PRIVACY_TIERS.includes(req.privacyTier)) {
    return {
      allowed: false,
      effectiveAction: "blocked",
      fallbackAction: null,
      recommendedRuntime: null,
      reason: `Unsupported privacyTier: ${req.privacyTier}`,
    };
  }
  if (!TRANSPORT_MODES.includes(req.transport)) {
    return {
      allowed: false,
      effectiveAction: "blocked",
      fallbackAction: null,
      recommendedRuntime: null,
      reason: `Unsupported transport: ${req.transport}`,
    };
  }

  // Offline `.mclisting` bundle export never touches the network and is safe across all forms
  if (action === "export_bundle" || req.transport === "airgapped_bundle") {
    return {
      allowed: true,
      effectiveAction: "export_bundle",
      fallbackAction: null,
      recommendedRuntime: caps.isNative ? null : "mastercoin_desktop",
      reason: null,
    };
  }

  const tierOk = caps.allowedLivePrivacyTiers.includes(req.privacyTier);
  const transportOk = caps.allowedLiveTransports.includes(req.transport);

  if (tierOk && transportOk) {
    return {
      allowed: true,
      effectiveAction: "live_publish",
      fallbackAction: null,
      recommendedRuntime: null,
      reason: null,
    };
  }

  const reasons = [];
  if (!tierOk) {
    reasons.push(`privacyTier '${req.privacyTier}' would be compromised by live publishing in '${caps.surface}'`);
  }
  if (!transportOk) {
    reasons.push(`transport '${req.transport}' is not natively enforceable in '${caps.surface}'`);
  }

  return {
    allowed: false,
    effectiveAction: "blocked",
    fallbackAction: "export_bundle",
    recommendedRuntime: "mastercoin_qt",
    reason: `${reasons.join("; ")}. Live publish closed — export an offline .mclisting bundle and broadcast from mastercoin-qt or mastercoin-desktop.`,
  };
}

export const WALLET_TYPES = Object.freeze([
  "mastercoin_qt",
  "mastercoin_desktop",
  "mobile_wallet",
  "browser_extension",
  "pwa_wallet",
]);

/**
 * Fail-closed wallet capability matrix.
 *
 * Cuts off wallet types from transaction classes they cannot safely sign,
 * store long-term keys for, or keep private:
 * - `pwa_wallet`: public clearnet only, small `buy_it_now` / `atomic_digital_download`
 *   (<= 0.025 BTC / 2,500,000 sats). Cuts off 2-of-3 escrow, milestone services,
 *   auctions, high-value spends, L1 DCAN anchoring, and all Tor/I2P/Mixnet/FBP1/MSCM1 live txs.
 * - `browser_extension`: public clearnet hot-wallet cap (<= 0.1 BTC / 10,000,000 sats),
 *   allows `buy_it_now`, `escrow_2of3`, `atomic_digital_download`. Cuts off milestone/auction
 *   long-term escrow, >0.1 BTC spends, L1 DCAN anchoring, and Tor/I2P/Mixnet/FBP1/MSCM1 live txs.
 * - `mobile_wallet`: native Tor + FBP1 + MSCM1 + all 5 settlement modes up to 0.5 BTC
 *   (50,000,000 sats). Cuts off Mixnet/I2P live broadcast, direct L1 DCAN anchoring, and >0.5 BTC spends.
 * - `mastercoin_desktop` & `mastercoin_qt`: full native protocol support (all privacy tiers,
 *   all 5 settlement modes, Mixnet/I2P/Tor, L1 DCAN anchoring, uncapped up to MAX_ATOMIC).
 *
 * @param {string} walletType
 */
export function evaluateWalletCapabilities(walletType) {
  if (!WALLET_TYPES.includes(walletType)) {
    throw new Error(`Unknown walletType: ${walletType}`);
  }

  if (walletType === "mastercoin_qt" || walletType === "mastercoin_desktop") {
    return Object.freeze({
      walletType,
      isNative: true,
      allowedSettlementModes: Object.freeze([...SETTLEMENT_MODES]),
      allowedPrivacyTiers: Object.freeze([...PRIVACY_TIERS]),
      allowedTransports: Object.freeze([...TRANSPORT_MODES]),
      maxAtomicSpend: MAX_ATOMIC,
      canBroadcastDcanAnchor: true,
      canVerifyReceiptsOffline: true,
    });
  }

  if (walletType === "mobile_wallet") {
    return Object.freeze({
      walletType,
      isNative: true,
      allowedSettlementModes: Object.freeze([...SETTLEMENT_MODES]),
      allowedPrivacyTiers: Object.freeze(["public_clearnet", "public_tor", "circle_sealed_fbp1", "direct_mscm1"]),
      allowedTransports: Object.freeze(["clearnet_https", "tor_onion", "airgapped_bundle"]),
      maxAtomicSpend: 50000000n, // 0.5 BTC mobile hot-wallet safety cap
      canBroadcastDcanAnchor: false,
      canVerifyReceiptsOffline: true,
    });
  }

  if (walletType === "browser_extension") {
    return Object.freeze({
      walletType,
      isNative: false,
      allowedSettlementModes: Object.freeze(["buy_it_now", "escrow_2of3", "atomic_digital_download"]),
      allowedPrivacyTiers: Object.freeze(["public_clearnet"]),
      allowedTransports: Object.freeze(["clearnet_https", "airgapped_bundle"]),
      maxAtomicSpend: 10000000n, // 0.1 BTC extension hot-wallet safety cap
      canBroadcastDcanAnchor: false,
      canVerifyReceiptsOffline: true,
    });
  }

  // pwa_wallet — strictest browser hot-wallet cut-off
  return Object.freeze({
    walletType: "pwa_wallet",
    isNative: false,
    allowedSettlementModes: Object.freeze(["buy_it_now", "atomic_digital_download"]),
    allowedPrivacyTiers: Object.freeze(["public_clearnet"]),
    allowedTransports: Object.freeze(["clearnet_https", "airgapped_bundle"]),
    maxAtomicSpend: 2500000n, // 0.025 BTC PWA safety cap
    canBroadcastDcanAnchor: false,
    canVerifyReceiptsOffline: true,
  });
}

/**
 * Enforce fail-closed wallet transaction cut-offs for a `.mclisting` bundle.
 *
 * @param {{
 *   walletType: string,
 *   bundle: object,
 *   requireDcanAnchorBroadcast?: boolean,
 * }} req
 * @returns {{
 *   allowed: boolean,
 *   walletType: string,
 *   blockedReasons: string[],
 *   handoffTarget: "mastercoin_qt" | "mastercoin_desktop" | null,
 *   maxAtomicSpend: string,
 * }}
 */
export function enforceWalletTransactionPolicy(req) {
  const caps = evaluateWalletCapabilities(req.walletType);
  const bundle = req.bundle;
  if (!bundle || bundle.schema !== MCLISTING_SCHEMA || !bundle.listing || !bundle.privacy) {
    return {
      allowed: false,
      walletType: caps.walletType,
      blockedReasons: ["Invalid or unverified .mclisting bundle"],
      handoffTarget: "mastercoin_qt",
      maxAtomicSpend: caps.maxAtomicSpend.toString(),
    };
  }

  const blockedReasons = [];
  const priceAtomic = BigInt(parseCanonicalAtomic(bundle.listing.priceAtomic));
  const settlementMode = bundle.listing.settlementMode;
  const privacyTier = bundle.privacy.tier;
  const transport = bundle.privacy.transport;

  if (!caps.allowedSettlementModes.includes(settlementMode)) {
    blockedReasons.push(
      `settlementMode '${settlementMode}' is cut off on '${caps.walletType}' (browser/hot storage is unsafe for this contract class)`
    );
  }
  if (!caps.allowedPrivacyTiers.includes(privacyTier)) {
    blockedReasons.push(
      `privacyTier '${privacyTier}' is cut off on '${caps.walletType}' (would compromise privacy guarantees)`
    );
  }
  if (!caps.allowedTransports.includes(transport)) {
    blockedReasons.push(
      `transport '${transport}' is cut off on '${caps.walletType}' (no native anonymity daemon)`
    );
  }
  if (priceAtomic > caps.maxAtomicSpend) {
    blockedReasons.push(
      `amount ${priceAtomic.toString()} exceeds '${caps.walletType}' safety cap (${caps.maxAtomicSpend.toString()} atomic units)`
    );
  }
  if ((req.requireDcanAnchorBroadcast || Boolean(bundle.listing.dcanRecordRef)) && !caps.canBroadcastDcanAnchor) {
    blockedReasons.push(
      `L1 DCAN v1 provenance anchor broadcast is cut off on '${caps.walletType}' (requires mastercoin-qt or mastercoin-desktop)`
    );
  }

  return {
    allowed: blockedReasons.length === 0,
    walletType: caps.walletType,
    blockedReasons,
    handoffTarget: blockedReasons.length === 0 ? null : "mastercoin_qt",
    maxAtomicSpend: caps.maxAtomicSpend.toString(),
  };
}

/**
 * Build a wallet-safe `mastercoin-draft://` checkout handoff from a `.mclisting` bundle.
 * Always checks `enforceWalletTransactionPolicy` first so cut-off wallets cannot sign
 * unsafe or privacy-compromising transactions and instead receive a native handoff.
 *
 * @param {object} bundle
 * @param {{ walletType: string, requireDcanAnchorBroadcast?: boolean }} opts
 * @returns {{
 *   allowedToSignDirectly: boolean,
 *   walletType: string,
 *   targetWallet: string,
 *   draftUri: string,
 *   verifyCode: string,
 *   bundleSha256: string,
 *   blockedReasons: string[],
 * }}
 */
export function buildWalletCheckoutHandoff(bundle, opts) {
  const expectedHash = computeMclistingBundleHash(bundle);
  if (!constantTimeEqual(String(bundle.bundleSha256 || ""), expectedHash)) {
    throw new Error("Refusing wallet checkout handoff: bundleSha256 mismatch");
  }
  const policy = enforceWalletTransactionPolicy({
    walletType: opts.walletType,
    bundle,
    requireDcanAnchorBroadcast: opts.requireDcanAnchorBroadcast,
  });
  const verifyCode =
    "MC-" +
    sha256Hex(`Mastercoin:ChatVerify:v1|${bundle.bundleSha256}|${bundle.listing.priceAtomic}|${bundle.listing.settlementMode}`)
      .slice(0, 8)
      .toUpperCase();

  const mediaCommitment = sha256Hex(bundle.media_sha256s.join(","));
  const params = new URLSearchParams({
    v: "1",
    mode: bundle.listing.settlementMode,
    amount: bundle.listing.priceAtomic,
    asset: bundle.listing.assetSymbol || "BTC",
    bundle: bundle.bundleSha256,
    media: mediaCommitment.slice(0, 32),
    verify: verifyCode,
    privacy: bundle.privacy.tier,
  });
  if (bundle.listing.dcanRecordRef) {
    params.set("dcan", bundle.listing.dcanRecordRef);
  }

  return {
    allowedToSignDirectly: policy.allowed,
    walletType: policy.walletType,
    targetWallet: policy.allowed ? policy.walletType : policy.handoffTarget,
    draftUri: `mastercoin-draft://checkout?${params.toString()}`,
    verifyCode,
    bundleSha256: bundle.bundleSha256,
    blockedReasons: policy.blockedReasons,
  };
}


