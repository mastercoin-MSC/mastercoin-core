/**
 * Zero-dependency pure-JS SHA-256 and secp256k1 BIP-66 / BIP-62 low-S ECDSA
 * verification matching `rust/crates/mastercoin-tx/src/crypto.rs` verbatim.
 *
 * Synchronous and runtime-agnostic (works identically in MV3 service workers,
 * browser popups, and Node.js with zero external npm dependencies).
 */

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

const rotr32 = (x, n) => (x >>> n) | (x << (32 - n));

export function sha256(input) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  const bitLen = BigInt(bytes.length) * 8n;
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setBigUint64(paddedLen - 8, bitLen, false);

  let h0 = SHA256_IV[0];
  let h1 = SHA256_IV[1];
  let h2 = SHA256_IV[2];
  let h3 = SHA256_IV[3];
  let h4 = SHA256_IV[4];
  let h5 = SHA256_IV[5];
  let h6 = SHA256_IV[6];
  let h7 = SHA256_IV[7];

  const w = new Uint32Array(64);
  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = view.getUint32(off + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i += 1) {
      const S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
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

export function bytesToHex(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i += 1) {
    s += bytes[i].toString(16).padStart(2, "0");
  }
  return s;
}

export function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length === 0 || hex.length % 2 !== 0 || !/^[0-9a-f]+$/.test(hex)) {
    throw new Error("Expected canonical lowercase even-length hex");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function sha256Hex(input) {
  return bytesToHex(sha256(input));
}

export function ctEqualBytes(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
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

// ---------------------------------------------------------------------------
// secp256k1 curve parameters & Jacobian point arithmetic (BigInt)
// ---------------------------------------------------------------------------

export const SECP256K1_P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
export const SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
export const SECP256K1_HALF_N = SECP256K1_N >> 1n;
const SECP256K1_GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
const SECP256K1_GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;
const SQRT_EXP = (SECP256K1_P + 1n) >> 2n;

function mod(a, m) {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

function modPow(base, exp, m) {
  let result = 1n;
  let b = mod(base, m);
  let e = exp;
  while (e > 0n) {
    if ((e & 1n) === 1n) result = (result * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return result;
}

function modInv(a, m) {
  let t = 0n;
  let newT = 1n;
  let r = m;
  let newR = mod(a, m);
  if (newR === 0n) throw new Error("Cannot invert zero modulo prime");
  while (newR !== 0n) {
    const q = r / newR;
    [t, newT] = [newT, t - q * newT];
    [r, newR] = [newR, r - q * newR];
  }
  if (r !== 1n) throw new Error("Value is not invertible");
  return t < 0n ? t + m : t;
}

function bytesToBigInt(bytes) {
  let v = 0n;
  for (let i = 0; i < bytes.length; i += 1) {
    v = (v << 8n) | BigInt(bytes[i]);
  }
  return v;
}

const POINT_INF = Object.freeze({ x: 0n, y: 1n, z: 0n, inf: true });
const POINT_G = Object.freeze({ x: SECP256K1_GX, y: SECP256K1_GY, z: 1n, inf: false });

function pointDouble(pt) {
  if (pt.inf || pt.y === 0n) return POINT_INF;
  const P = SECP256K1_P;
  const y2 = (pt.y * pt.y) % P;
  const s = (4n * pt.x * y2) % P;
  const x2 = (pt.x * pt.x) % P;
  const m = (3n * x2) % P;
  const x3 = mod(m * m - 2n * s, P);
  const y4 = (y2 * y2) % P;
  const y3 = mod(m * (s - x3) - 8n * y4, P);
  const z3 = (2n * pt.y * pt.z) % P;
  return { x: x3, y: y3, z: z3, inf: false };
}

function pointAdd(p1, p2) {
  if (p1.inf) return p2;
  if (p2.inf) return p1;
  const P = SECP256K1_P;
  const z1z1 = (p1.z * p1.z) % P;
  const z2z2 = (p2.z * p2.z) % P;
  const u1 = (p1.x * z2z2) % P;
  const u2 = (p2.x * z1z1) % P;
  const s1 = (p1.y * p2.z * z2z2) % P;
  const s2 = (p2.y * p1.z * z1z1) % P;
  if (u1 === u2) {
    return s1 === s2 ? pointDouble(p1) : POINT_INF;
  }
  const h = mod(u2 - u1, P);
  const r = mod(s2 - s1, P);
  const h2 = (h * h) % P;
  const h3 = (h2 * h) % P;
  const u1h2 = (u1 * h2) % P;
  const x3 = mod(r * r - h3 - 2n * u1h2, P);
  const y3 = mod(r * (u1h2 - x3) - s1 * h3, P);
  const z3 = (h * p1.z * p2.z) % P;
  return { x: x3, y: y3, z: z3, inf: false };
}

function pointMul(pt, scalar) {
  if (pt.inf || scalar === 0n) return POINT_INF;
  let acc = POINT_INF;
  let cur = pt;
  let k = scalar;
  while (k > 0n) {
    if ((k & 1n) === 1n) acc = pointAdd(acc, cur);
    cur = pointDouble(cur);
    k >>= 1n;
  }
  return acc;
}

function pointToAffine(pt) {
  if (pt.inf || pt.z === 0n) return null;
  const P = SECP256K1_P;
  const zInv = modInv(pt.z, P);
  const zInv2 = (zInv * zInv) % P;
  const zInv3 = (zInv2 * zInv) % P;
  return {
    x: (pt.x * zInv2) % P,
    y: (pt.y * zInv3) % P,
  };
}

/**
 * Validate and decompress a 33-byte SEC1 compressed secp256k1 public key
 * (`02` / `03` prefix and x^3 + 7 is a quadratic residue mod p).
 */
export function decompressCompressedPubkey(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length !== 33) {
    throw new Error("Compressed pubkey must be exactly 33 bytes");
  }
  const prefix = bytes[0];
  if (prefix !== 0x02 && prefix !== 0x03) {
    throw new Error("Invalid compressed pubkey prefix (expected 02 or 03)");
  }
  const x = bytesToBigInt(bytes.subarray(1, 33));
  if (x >= SECP256K1_P) {
    throw new Error("Compressed pubkey x coordinate >= p");
  }
  const rhs = mod(mod(x * x, SECP256K1_P) * x + 7n, SECP256K1_P);
  let y = modPow(rhs, SQRT_EXP, SECP256K1_P);
  if ((y * y) % SECP256K1_P !== rhs) {
    throw new Error("Compressed pubkey is not a valid point on secp256k1");
  }
  const wantOdd = prefix === 0x03;
  if (((y & 1n) === 1n) !== wantOdd) {
    y = SECP256K1_P - y;
  }
  return { x, y, z: 1n, inf: false };
}

export function validateCompressedPubkeyHex(hex, field = "pubkey") {
  if (typeof hex !== "string" || hex.length !== 66 || !/^(02|03)[0-9a-f]{64}$/.test(hex)) {
    throw new Error(`${field} must be a 33-byte (66-char) canonical lowercase compressed secp256k1 pubkey`);
  }
  decompressCompressedPubkey(hexToBytes(hex));
  return hex;
}

/**
 * Strict BIP-66 DER ECDSA signature decoder matching `decode_der_sig` in
 * `rust/crates/mastercoin-tx/src/crypto.rs`.
 */
export function decodeDerSig(der) {
  if (!(der instanceof Uint8Array)) {
    throw new Error("DER signature must be a Uint8Array");
  }
  if (der.length < 8 || der.length > 72 || der[0] !== 0x30 || der[1] + 2 !== der.length) {
    throw new Error("Malformed BIP-66 DER sequence");
  }
  let pos = 2;
  const readInt = () => {
    if (pos + 2 > der.length || der[pos] !== 0x02) {
      throw new Error("Expected BIP-66 DER integer tag 0x02");
    }
    const len = der[pos + 1];
    pos += 2;
    if (len === 0 || pos + len > der.length) {
      throw new Error("Invalid BIP-66 DER integer length");
    }
    const slice = der.subarray(pos, pos + len);
    pos += len;
    if ((slice[0] & 0x80) !== 0) {
      throw new Error("Negative DER integer is invalid under BIP-66");
    }
    if (slice[0] === 0x00 && (slice.length === 1 || (slice[1] & 0x80) === 0)) {
      throw new Error("Non-minimal leading zero in BIP-66 DER integer");
    }
    const trimmed = slice[0] === 0x00 ? slice.subarray(1) : slice;
    if (trimmed.length > 32) {
      throw new Error("DER integer exceeds 32 bytes");
    }
    return bytesToBigInt(trimmed);
  };
  const r = readInt();
  const s = readInt();
  if (pos !== der.length) {
    throw new Error("Trailing bytes in BIP-66 DER signature");
  }
  return { r, s };
}

/**
 * Verify a strict BIP-66 + BIP-62/146 low-S DER secp256k1 ECDSA signature
 * against a 33-byte compressed public key and 32-byte message digest.
 */
export function verifyEcdsaDer(pubkeyBytes, msgHashBytes, derBytes) {
  if (!(msgHashBytes instanceof Uint8Array) || msgHashBytes.length !== 32) {
    throw new Error("Message digest must be exactly 32 bytes");
  }
  const { r, s } = decodeDerSig(derBytes);
  if (r === 0n || s === 0n || r >= SECP256K1_N || s > SECP256K1_HALF_N) {
    return false;
  }
  const q = decompressCompressedPubkey(pubkeyBytes);
  const z = bytesToBigInt(msgHashBytes) % SECP256K1_N;
  const w = modInv(s, SECP256K1_N);
  const u1 = (z * w) % SECP256K1_N;
  const u2 = (r * w) % SECP256K1_N;
  const p = pointAdd(pointMul(POINT_G, u1), pointMul(q, u2));
  const aff = pointToAffine(p);
  if (!aff) return false;
  return (aff.x % SECP256K1_N) === r;
}
