/**
 * Zero-dependency cryptographic and validation primitives for Browser + Node.js.
 *
 * Implements FIPS 180-4 SHA-256 synchronously in pure JavaScript (no `node:crypto`
 * imports), secp256k1 compressed pubkey validation via BigInt modular arithmetic,
 * strict BigInt integer parsing, and constant-time equality.
 */

const TEXT_ENCODER = new TextEncoder();

export const MAX_ATOMIC = 9223372036854775807n; // i64::MAX
export const MIN_ATOMIC = 1n;
export const MAX_U64 = 18446744073709551615n; // u64::MAX
export const VALID_NETWORKS = Object.freeze(["mainnet", "signet", "regtest"]);

const SECP256K1_P =
  0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const SECP256K1_EULER_EXP = (SECP256K1_P - 1n) >> 1n;

const CANONICAL_DEC_RE = /^(?:0|[1-9][0-9]*)$/;
const LOWER_HEX_RE = /^[0-9a-f]+$/;

// FIPS 180-4 SHA-256 round constants
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
  0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
  0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
  0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
  0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
  0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
  0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
  0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
  0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

/**
 * Convert a UTF-8 string or Uint8Array to a Uint8Array.
 * @param {string | Uint8Array} input
 * @returns {Uint8Array}
 */
export function toBytes(input) {
  if (input instanceof Uint8Array) {
    return input;
  }
  if (typeof input === "string") {
    return TEXT_ENCODER.encode(input);
  }
  throw new TypeError("Expected Uint8Array or string");
}

/**
 * Concatenate multiple Uint8Array / string chunks into one Uint8Array.
 * @param {...(Uint8Array | string)} chunks
 * @returns {Uint8Array}
 */
export function concatBytes(...chunks) {
  const parts = chunks.map(toBytes);
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

/**
 * Synchronous pure-JS FIPS 180-4 SHA-256 returning a 32-byte Uint8Array.
 * @param {Uint8Array | string} input
 * @returns {Uint8Array}
 */
export function sha256Bytes(input) {
  const msg = toBytes(input);
  const len = msg.length;
  const bitLenHi = Math.floor(len / 0x20000000);
  const bitLenLo = (len << 3) >>> 0;

  // Pad to multiple of 64 bytes: 0x80, zeros, 64-bit big-endian bit length
  const paddedLen = (((len + 9 + 63) >>> 6) << 6);
  const buf = new Uint8Array(paddedLen);
  buf.set(msg, 0);
  buf[len] = 0x80;
  const view = new DataView(buf.buffer);
  view.setUint32(paddedLen - 8, bitLenHi, false);
  view.setUint32(paddedLen - 4, bitLenLo, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 =
        ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^
        ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^
        (w[i - 15] >>> 3);
      const s1 =
        ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^
        ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^
        (w[i - 2] >>> 10);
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

  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  outView.setUint32(0, h0, false);
  outView.setUint32(4, h1, false);
  outView.setUint32(8, h2, false);
  outView.setUint32(12, h3, false);
  outView.setUint32(16, h4, false);
  outView.setUint32(20, h5, false);
  outView.setUint32(24, h6, false);
  outView.setUint32(28, h7, false);
  return out;
}

/**
 * Encode bytes to canonical lowercase hexadecimal string.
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
 * Compute SHA-256 and return canonical 64-character lowercase hex string.
 * @param {Uint8Array | string} input
 * @returns {string}
 */
export function sha256Hex(input) {
  return bytesToHex(sha256Bytes(input));
}

/**
 * Check whether `str` is canonical lowercase hex representing `byteLen` bytes.
 * @param {unknown} str
 * @param {number} byteLen
 * @returns {boolean}
 */
export function isCanonicalLowerHex(str, byteLen) {
  return (
    typeof str === "string" &&
    str.length === byteLen * 2 &&
    LOWER_HEX_RE.test(str)
  );
}

/**
 * Strictly decode canonical lowercase hex into a Uint8Array.
 * Rejects uppercase hex, odd lengths, whitespace, or wrong byte length.
 * @param {string} hex
 * @param {number} [expectedBytes]
 * @returns {Uint8Array}
 */
export function hexToBytes(hex, expectedBytes) {
  if (typeof hex !== "string" || hex.length === 0 || hex.length % 2 !== 0 || !LOWER_HEX_RE.test(hex)) {
    throw new Error("Invalid canonical lowercase hex string");
  }
  const byteLen = hex.length / 2;
  if (expectedBytes !== undefined && byteLen !== expectedBytes) {
    throw new Error(`Expected ${expectedBytes} bytes (${expectedBytes * 2} hex chars), got ${byteLen}`);
  }
  const out = new Uint8Array(byteLen);
  for (let i = 0; i < byteLen; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Constant-time string equality over ASCII/UTF-8 strings.
 * @param {string} a
 * @param {string} b
 * @returns {boolean}
 */
export function constantTimeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const ab = toBytes(a);
  const bb = toBytes(b);
  if (ab.length !== bb.length) return false;
  let diff = 0;
  for (let i = 0; i < ab.length; i++) {
    diff |= ab[i] ^ bb[i];
  }
  return diff === 0;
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

/**
 * Return true iff `pkHex` is a valid 33-byte compressed secp256k1 public key
 * (66 lowercase hex chars, prefix 02/03, x on curve y^2 = x^3 + 7 mod p).
 * @param {unknown} pkHex
 * @returns {boolean}
 */
export function isValidCompressedPubkeyHex(pkHex) {
  if (!isCanonicalLowerHex(pkHex, 33)) return false;
  const prefix = pkHex.slice(0, 2);
  if (prefix !== "02" && prefix !== "03") return false;
  const x = BigInt("0x" + pkHex.slice(2));
  if (x === 0n || x >= SECP256K1_P) return false;
  const rhs = (modPow(x, 3n, SECP256K1_P) + 7n) % SECP256K1_P;
  return rhs !== 0n && modPow(rhs, SECP256K1_EULER_EXP, SECP256K1_P) === 1n;
}

/**
 * Return true iff `str` contains any ASCII control character (< 0x20 or 0x7F).
 * @param {string} str
 * @returns {boolean}
 */
export function hasControlChars(str) {
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) return true;
  }
  return false;
}

/**
 * Return true iff `str` is printable ASCII (0x20..=0x7E) or strictly non-whitespace printable ASCII.
 * @param {string} str
 * @returns {boolean}
 */
export function isAscii(str) {
  for (let i = 0; i < str.length; i++) {
    if (str.charCodeAt(i) > 0x7f) return false;
  }
  return true;
}

/**
 * Strictly parse an exact non-negative BigInt from bigint, safe integer number,
 * or canonical decimal string (`0` or `[1-9][0-9]*`).
 * Rejects booleans, floats, NaN, Infinity, negative numbers, leading zeros, and whitespace.
 *
 * @param {bigint | number | string} value
 * @param {{ min?: bigint, max?: bigint, name?: string }} [opts]
 * @returns {bigint}
 */
export function parseExactBigInt(value, opts = {}) {
  const { min = 0n, max = MAX_U64, name = "value" } = opts;
  let parsed;
  if (typeof value === "bigint") {
    parsed = value;
  } else if (typeof value === "number") {
    if (!Number.isFinite(value) || !Number.isInteger(value) || !Number.isSafeInteger(value)) {
      throw new RangeError(`${name} must be a finite safe integer, BigInt, or canonical decimal string`);
    }
    parsed = BigInt(value);
  } else if (typeof value === "string") {
    if (value.length === 0 || value.length > 32 || !CANONICAL_DEC_RE.test(value)) {
      throw new RangeError(`${name} must be a canonical non-negative decimal integer string`);
    }
    parsed = BigInt(value);
  } else {
    throw new TypeError(`${name} must be a BigInt, safe integer, or canonical decimal string`);
  }

  if (parsed < min || parsed > max) {
    throw new RangeError(`${name} out of range [${min}, ${max}]: ${parsed}`);
  }
  return parsed;
}
