// Zero-dependency classifieds verification engine.
// Pure-JS SHA-256 + secp256k1 adapted from web/mastercoin-extension/crypto_secp256k1.js,
// commerce-link/QR logic with rust/crates/mastercoin-escrow/src/commerce_link.rs parity,
// and Doorstep QR meetup handoff with rust/crates/mastercoin-escrow/src/subscriptions.rs parity.

export const MAX_ATOMIC = 9223372036854775807n;
export const MIN_ATOMIC = 1n;
export const MAX_EXPIRY_UNIX = 4102444800n;
export const MAX_URI_LEN = 2048;
export const ESCROW_TIMEOUT_MIN_BLOCKS = 6;
export const ESCROW_TIMEOUT_MAX_BLOCKS = 100800;
export const ESCROW_FEE_MAX_BPS = 1000;
export const MAX_DOORSTEP_QR_URI_LEN = 512;
export const MAX_RESPONSES = 8;
export const MAX_HITS_PER_RESPONSE = 100;
export const MAX_TOMBSTONES_PER_RESPONSE = 256;

export const COMMERCE_URI_CS_DOMAIN = "Mastercoin:CommerceLinkCS:v1\0";
export const DOORSTEP_QR_DOMAIN = "Mastercoin:DoorstepDeliveryQr:v1\0";
export const DOORSTEP_QR_PREFIX = "mastercoin://delivery-confirm?";
export const LISTING_DOMAIN = "Mastercoin:ClassifiedsListing:v1\0";
export const TOMBSTONE_DOMAIN = "Mastercoin:ClassifiedsTombstone:v1\0";
export const TRUSTED_CIRCLE_BOX_DOMAIN = "Mastercoin/TrustedCircleBox/v1\0";
export const TRUSTED_CIRCLE_STREAM_DOMAIN = "Mastercoin/TrustedCircleStream/v1\0";
export const TRUSTED_CIRCLE_ENVELOPE_DOMAIN = "Mastercoin:TrustedCircleEnvelope:v1\0";
export const DCAN_RECORD_PROFILE = "mastercoin-record-contract/v1";
export const DCAN_ANCHOR_BYTES = 65;
export const DCAN_MERKLE_LEAF_PREFIX = "\x00sj-chain-hash-v1\n";

export const CATEGORIES = ["vehicles", "electronics", "furniture", "tools", "bikes", "books", "tickets", "free", "other"];
export const DELIVERIES = ["pickup", "same-day", "shipped"];

const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);
const IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);
const rotr = (x, n) => (x >>> n) | (x << (32 - n));

export function utf8ToBytes(s) {
  return new TextEncoder().encode(String(s));
}

export function sha256(input) {
  const bytes = input instanceof Uint8Array ? input : utf8ToBytes(input);
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  const v = new DataView(padded.buffer);
  v.setBigUint64(paddedLen - 8, BigInt(bytes.length) * 8n, false);
  let [h0, h1, h2, h3, h4, h5, h6, h7] = IV;
  const w = new Uint32Array(64);
  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = v.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + K[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }
  const out = new Uint8Array(32);
  const ov = new DataView(out.buffer);
  [h0, h1, h2, h3, h4, h5, h6, h7].forEach((x, i) => ov.setUint32(i * 4, x, false));
  return out;
}

export function bytesToHex(b) {
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}

export function hexToBytes(hex) {
  if (typeof hex !== "string" || !hex.length || hex.length % 2 || !/^[0-9a-f]+$/.test(hex)) {
    throw new Error("canonical lowercase hex required");
  }
  const o = new Uint8Array(hex.length / 2);
  for (let i = 0; i < o.length; i++) o[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return o;
}

export function sha256Hex(x) {
  return bytesToHex(sha256(x));
}

function concat(...arrs) {
  const n = arrs.reduce((a, x) => a + x.length, 0);
  const o = new Uint8Array(n);
  let p = 0;
  for (const a of arrs) {
    o.set(a, p);
    p += a.length;
  }
  return o;
}

function u32be(n) {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n, false);
  return b;
}

function u64be(n) {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n), false);
  return b;
}

export function ctEqBytes(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export function hmacSha256(key, data) {
  const k = key.length > 64 ? sha256(key) : key;
  const block = new Uint8Array(64);
  block.set(k);
  const ipad = new Uint8Array(64);
  const opad = new Uint8Array(64);
  for (let i = 0; i < 64; i++) {
    ipad[i] = block[i] ^ 0x36;
    opad[i] = block[i] ^ 0x5c;
  }
  return sha256(concat(opad, sha256(concat(ipad, data))));
}

// ---- secp256k1 ----
export const P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
export const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
export const HALF_N = N >> 1n;
const GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
const GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;
const mod = (a, m) => {
  const r = a % m;
  return r >= 0n ? r : r + m;
};

function modPow(b, e, m) {
  let r = 1n;
  b = mod(b, m);
  while (e > 0n) {
    if (e & 1n) r = (r * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return r;
}

function modInv(a, m) {
  let t = 0n, nt = 1n, r = m, nr = mod(a, m);
  if (!nr) throw new Error("invert zero");
  while (nr) {
    const q = r / nr;
    [t, nt] = [nt, t - q * nt];
    [r, nr] = [nr, r - q * nr];
  }
  if (r !== 1n) throw new Error("not invertible");
  return t < 0n ? t + m : t;
}

const b2i = (b) => {
  let v = 0n;
  for (const x of b) v = (v << 8n) | BigInt(x);
  return v;
};

const i2b = (v, len = 32) => {
  const o = new Uint8Array(len);
  for (let i = len - 1; i >= 0; i--) {
    o[i] = Number(v & 255n);
    v >>= 8n;
  }
  return o;
};

const INF = { x: 0n, y: 1n, z: 0n, inf: true };
const G = { x: GX, y: GY, z: 1n, inf: false };

function dbl(pt) {
  if (pt.inf || !pt.y) return INF;
  const y2 = (pt.y * pt.y) % P;
  const s = (4n * pt.x * y2) % P;
  const m = (3n * ((pt.x * pt.x) % P)) % P;
  const x3 = mod(m * m - 2n * s, P);
  const y3 = mod(m * (s - x3) - 8n * ((y2 * y2) % P), P);
  return { x: x3, y: y3, z: (2n * pt.y * pt.z) % P, inf: false };
}

function add(p1, p2) {
  if (p1.inf) return p2;
  if (p2.inf) return p1;
  const z1 = (p1.z * p1.z) % P;
  const z2 = (p2.z * p2.z) % P;
  const u1 = (p1.x * z2) % P;
  const u2 = (p2.x * z1) % P;
  const s1 = (p1.y * p2.z % P) * z2 % P;
  const s2 = (p2.y * p1.z % P) * z1 % P;
  if (u1 === u2) return s1 === s2 ? dbl(p1) : INF;
  const h = mod(u2 - u1, P);
  const r = mod(s2 - s1, P);
  const h2 = (h * h) % P;
  const h3 = (h2 * h) % P;
  const u1h2 = (u1 * h2) % P;
  const x3 = mod(r * r - h3 - 2n * u1h2, P);
  return { x: x3, y: mod(r * (u1h2 - x3) - s1 * h3, P), z: (h * p1.z % P) * p2.z % P, inf: false };
}

function mul(pt, k) {
  let acc = INF;
  let cur = pt;
  while (k > 0n) {
    if (k & 1n) acc = add(acc, cur);
    cur = dbl(cur);
    k >>= 1n;
  }
  return acc;
}

function affine(pt) {
  if (pt.inf || !pt.z) return null;
  const zi = modInv(pt.z, P);
  const zi2 = (zi * zi) % P;
  return { x: (pt.x * zi2) % P, y: ((pt.y * zi2) % P) * zi % P };
}

export function decompressPubkey(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length !== 33) throw new Error("pubkey 33 bytes");
  if (bytes[0] !== 2 && bytes[0] !== 3) throw new Error("pubkey prefix");
  const x = b2i(bytes.subarray(1));
  if (x >= P) throw new Error("pubkey x>=p");
  const rhs = mod(mod(x * x, P) * x + 7n, P);
  let y = modPow(rhs, (P + 1n) >> 2n, P);
  if ((y * y) % P !== rhs) throw new Error("pubkey off curve");
  if (((y & 1n) === 1n) !== (bytes[0] === 3)) y = P - y;
  return { x, y, z: 1n, inf: false };
}

export function validatePubkeyHex(hex) {
  if (typeof hex !== "string" || !/^(02|03)[0-9a-f]{64}$/.test(hex)) {
    throw new Error("compressed pubkey hex required");
  }
  decompressPubkey(hexToBytes(hex));
  return hex;
}

export function privToPubHex(privBytes) {
  if (!(privBytes instanceof Uint8Array) || privBytes.length !== 32) throw new Error("priv 32 bytes");
  const d = b2i(privBytes);
  if (d < 1n || d >= N) throw new Error("priv out of range");
  const a = affine(mul(G, d));
  const prefix = (a.y & 1n) ? "03" : "02";
  return prefix + bytesToHex(i2b(a.x));
}

export function scalarMulG(secret) {
  const bytes = secret instanceof Uint8Array ? secret : hexToBytes(secret);
  return privToPubHex(bytes);
}

export function decodeDerSig(der) {
  if (!(der instanceof Uint8Array) || der.length < 8 || der.length > 72 || der[0] !== 0x30 || der[1] + 2 !== der.length) {
    throw new Error("malformed DER");
  }
  let pos = 2;
  const read = () => {
    if (pos + 2 > der.length || der[pos] !== 2) throw new Error("DER int tag");
    const len = der[pos + 1];
    pos += 2;
    if (!len || pos + len > der.length) throw new Error("DER len");
    const s = der.subarray(pos, pos + len);
    pos += len;
    if (s[0] & 0x80) throw new Error("DER negative");
    if (s[0] === 0 && (s.length === 1 || !(s[1] & 0x80))) throw new Error("DER non-minimal");
    const t = s[0] === 0 ? s.subarray(1) : s;
    if (t.length > 32) throw new Error("DER int >32");
    return b2i(t);
  };
  const r = read();
  const s = read();
  if (pos !== der.length) throw new Error("DER trailing");
  return { r, s };
}

export function encodeDerSig(r, s) {
  const enc = (v) => {
    let b = i2b(v);
    let i = 0;
    while (i < b.length - 1 && b[i] === 0) i++;
    b = b.subarray(i);
    if (b[0] & 0x80) b = concat(new Uint8Array([0]), b);
    return concat(new Uint8Array([2, b.length]), b);
  };
  const body = concat(enc(r), enc(s));
  return concat(new Uint8Array([0x30, body.length]), body);
}

export function validateBip66LowSDerHex(sigHex) {
  const bytes = hexToBytes(sigHex);
  const { r, s } = decodeDerSig(bytes);
  if (r < 1n || r >= N || s < 1n || s > HALF_N) {
    throw new Error("DER signature outside BIP-66 low-S range");
  }
  return { r, s, bytes };
}

export function verifyEcdsaDer(pubBytes, hashBytes, derBytes) {
  if (!(hashBytes instanceof Uint8Array) || hashBytes.length !== 32) throw new Error("hash 32");
  const { r, s } = decodeDerSig(derBytes);
  if (!r || !s || r >= N || s > HALF_N) return false;
  const q = decompressPubkey(pubBytes);
  const z = b2i(hashBytes) % N;
  const w = modInv(s, N);
  const pt = add(mul(G, (z * w) % N), mul(q, (r * w) % N));
  const a = affine(pt);
  return a ? a.x % N === r : false;
}

// RFC6979 deterministic signing (demo/test keys only in fixtures)
export function signEcdsaDer(privBytes, hashBytes) {
  const d = b2i(privBytes);
  if (d < 1n || d >= N) throw new Error("bad priv");
  const z = b2i(hashBytes);
  const bx = concat(privBytes, i2b(z >= N ? z - N : z));
  let v = new Uint8Array(32).fill(1);
  let k = new Uint8Array(32).fill(0);
  k = hmacSha256(k, concat(v, new Uint8Array([0]), bx));
  v = hmacSha256(k, v);
  k = hmacSha256(k, concat(v, new Uint8Array([1]), bx));
  v = hmacSha256(k, v);
  for (;;) {
    v = hmacSha256(k, v);
    const cand = b2i(v);
    if (cand >= 1n && cand < N) {
      const R = affine(mul(G, cand));
      const r = R.x % N;
      if (r) {
        let s = (modInv(cand, N) * (z + r * d)) % N;
        if (s) {
          if (s > HALF_N) s = N - s;
          return encodeDerSig(r, s);
        }
      }
    }
    k = hmacSha256(k, concat(v, new Uint8Array([0])));
    v = hmacSha256(k, v);
  }
}

// ---- Validation ----
const isAscii = (s) => typeof s === "string" && /^[\x20-\x7e]*$/.test(s);
const isCanonicalDecimalStr = (s) => typeof s === "string" && /^(0|[1-9][0-9]*)$/.test(s);

export function parsePriceAtomic(text) {
  if (typeof text === "bigint") {
    if (text < MIN_ATOMIC || text > MAX_ATOMIC) throw new Error("price out of 1..9223372036854775807");
    return text;
  }
  if (!isCanonicalDecimalStr(text)) throw new Error("price must be canonical integer string or BigInt");
  const v = BigInt(text);
  if (v < MIN_ATOMIC || v > MAX_ATOMIC) throw new Error("price out of 1..9223372036854775807");
  return v;
}

export function formatPrice(v) {
  return parsePriceAtomic(v).toString();
}

export function validateZip3(s) {
  if (typeof s !== "string" || !/^[0-9]{3}$/.test(s) || !isAscii(s)) {
    throw new Error("ZIP-3 must be exactly 3 ASCII digits");
  }
  return s;
}

export function validateGeohash(s) {
  if (typeof s !== "string" || !/^[0-9bcdefghjkmnpqrstuvwxyz]{1,12}$/.test(s)) {
    throw new Error("geohash must be 1..12 base32 chars (no a/i/l/o)");
  }
  return s;
}

export function validateListingId(s) {
  if (typeof s !== "string" || !/^[A-Za-z0-9._:-]{1,64}$/.test(s)) {
    throw new Error("listingId token");
  }
  return s;
}

function cleanText(s, max, field) {
  if (typeof s !== "string" || !isAscii(s) || /[\x00-\x1f\x7f]/.test(s)) {
    throw new Error(field + " ASCII text");
  }
  const t = s.trim();
  if (!t || t.length > max) throw new Error(field + " length");
  return t;
}

function parseExpiryUnix(val) {
  let v;
  if (typeof val === "bigint") {
    v = val;
  } else if (typeof val === "number") {
    if (!Number.isSafeInteger(val)) throw new Error("exp must be safe integer");
    v = BigInt(val);
  } else if (typeof val === "string") {
    if (!isCanonicalDecimalStr(val)) throw new Error("exp must be canonical decimal integer");
    v = BigInt(val);
  } else {
    throw new Error("exp must be canonical decimal integer");
  }
  if (v < 1n || v > MAX_EXPIRY_UNIX) throw new Error("exp out of 1..=4102444800");
  return v;
}

function parseCanonicalDecimalRange(s, min, max, field) {
  if (!isCanonicalDecimalStr(s)) throw new Error(`non-canonical decimal in '${field}'`);
  const v = BigInt(s);
  if (v < BigInt(min) || v > BigInt(max)) throw new Error(`${field} out of ${min}..=${max}`);
  return Number(v);
}

// ---- Listing & tombstone signing / verification ----
export function listingCanonical(l) {
  const endsAt = l.endsAt === undefined ? l.expiresAt : l.endsAt;
  return [
    l.listingId,
    l.title,
    l.category,
    String(l.priceAtomic),
    l.zip3,
    l.geohash || "",
    l.delivery,
    String(l.revision),
    String(l.expiresAt),
    String(endsAt),
    l.photoHash,
    l.trustedCircle ? "1" : "0",
    l.sellerPubkey,
  ].join("\x1f");
}

export function listingDigest(l) {
  return sha256(concat(utf8ToBytes(LISTING_DOMAIN), utf8ToBytes(listingCanonical(l))));
}

export function tombstoneCanonical(t) {
  return [t.listingId, t.kind, String(t.revision), t.sellerPubkey].join("\x1f");
}

export function tombstoneDigest(t) {
  return sha256(concat(utf8ToBytes(TOMBSTONE_DOMAIN), utf8ToBytes(tombstoneCanonical(t))));
}

export function validateListing(l) {
  if (!l || typeof l !== "object") throw new Error("listing object");
  validateListingId(l.listingId);
  cleanText(l.title, 120, "title");
  if (!CATEGORIES.includes(l.category)) throw new Error("category");
  parsePriceAtomic(l.priceAtomic);
  validateZip3(l.zip3);
  if (l.geohash !== undefined && l.geohash !== "") validateGeohash(l.geohash);
  if (!DELIVERIES.includes(l.delivery)) throw new Error("delivery");
  if (!Number.isSafeInteger(l.revision) || l.revision < 1) throw new Error("revision >=1");
  if (!Number.isSafeInteger(l.expiresAt) || l.expiresAt <= 0 || BigInt(l.expiresAt) > MAX_EXPIRY_UNIX) {
    throw new Error("expiresAt");
  }
  const endsAt = l.endsAt === undefined ? l.expiresAt : l.endsAt;
  if (!Number.isSafeInteger(endsAt) || endsAt <= 0 || endsAt > l.expiresAt) {
    throw new Error("endsAt");
  }
  if (typeof l.photoHash !== "string" || !/^[0-9a-f]{64}$/.test(l.photoHash)) throw new Error("photoHash 64 hex");
  validatePubkeyHex(l.sellerPubkey);
  if (typeof l.trustedCircle !== "boolean") throw new Error("trustedCircle bool");
  return l;
}

export function validateTombstone(t) {
  if (!t || typeof t !== "object") throw new Error("tombstone object");
  validateListingId(t.listingId);
  if (!["SoldOut", "Delisted"].includes(t.kind)) throw new Error("tombstone kind");
  if (!Number.isSafeInteger(t.revision) || t.revision < 1) throw new Error("tombstone revision");
  validatePubkeyHex(t.sellerPubkey);
  return t;
}

function sanitizedPublicListing(l) {
  return {
    listingId: l.listingId,
    title: l.title,
    category: l.category,
    priceAtomic: String(l.priceAtomic),
    zip3: l.zip3,
    geohash: l.geohash || "",
    delivery: l.delivery,
    revision: l.revision,
    expiresAt: l.expiresAt,
    endsAt: l.endsAt === undefined ? l.expiresAt : l.endsAt,
    photoHash: l.photoHash,
    sellerPubkey: l.sellerPubkey,
    trustedCircle: l.trustedCircle,
    sig: l.sig,
  };
}

export function signListing(l, privBytes) {
  validateListing(l);
  const endsAt = l.endsAt === undefined ? l.expiresAt : l.endsAt;
  const normalized = {
    listingId: l.listingId,
    title: l.title,
    category: l.category,
    priceAtomic: String(l.priceAtomic),
    zip3: l.zip3,
    geohash: l.geohash || "",
    delivery: l.delivery,
    revision: l.revision,
    expiresAt: l.expiresAt,
    endsAt,
    photoHash: l.photoHash,
    sellerPubkey: l.sellerPubkey,
    trustedCircle: l.trustedCircle,
  };
  const sig = bytesToHex(signEcdsaDer(privBytes, listingDigest(normalized)));
  return { ...normalized, sig };
}

export function verifyListing(l) {
  try {
    validateListing(l);
    if (typeof l.sig !== "string" || !l.sig.length) return false;
    return verifyEcdsaDer(
      hexToBytes(l.sellerPubkey),
      listingDigest({ ...l, priceAtomic: String(l.priceAtomic) }),
      hexToBytes(l.sig),
    );
  } catch {
    return false;
  }
}

export function signTombstone(t, privBytes) {
  validateTombstone(t);
  const normalized = {
    listingId: t.listingId,
    kind: t.kind,
    revision: t.revision,
    sellerPubkey: t.sellerPubkey,
  };
  return { ...normalized, sig: bytesToHex(signEcdsaDer(privBytes, tombstoneDigest(normalized))) };
}

export function verifyTombstone(t) {
  try {
    validateTombstone(t);
    if (typeof t.sig !== "string" || !t.sig.length) return false;
    return verifyEcdsaDer(hexToBytes(t.sellerPubkey), tombstoneDigest(t), hexToBytes(t.sig));
  } catch {
    return false;
  }
}

// ---- TrustedCircle encrypted sealed box (SHA-256 CTR + HMAC-SHA256 MAC) ----
const SEALED_ENVELOPE_KEYS = new Set([
  "visibility",
  "listingId",
  "sellerPubkey",
  "revision",
  "expiresAt",
  "nonceHex",
  "sealedBoxHex",
  "macHex",
  "sig",
]);
const MAX_SEALED_BOX_HEX_LEN = 16384;

function validateCircleKeyHex(circleKeyHex) {
  if (typeof circleKeyHex !== "string" || !/^[0-9a-f]{64}$/.test(circleKeyHex)) {
    throw new Error("circleKeyHex must be 64 lowercase hex chars");
  }
  return hexToBytes(circleKeyHex);
}

function trustedCircleSubkeys(keyBytes) {
  return {
    encKey: hmacSha256(keyBytes, utf8ToBytes("Mastercoin/TrustedCircleBox/enc\0")),
    macKey: hmacSha256(keyBytes, utf8ToBytes("Mastercoin/TrustedCircleBox/mac\0")),
  };
}

function sha256CtrXor(encKey, nonceBytes, inputBytes) {
  const out = new Uint8Array(inputBytes.length);
  const domain = utf8ToBytes(TRUSTED_CIRCLE_STREAM_DOMAIN);
  let ctr = 0;
  for (let off = 0; off < inputBytes.length; off += 32) {
    const ks = sha256(concat(domain, encKey, nonceBytes, u32be(ctr++)));
    const n = Math.min(32, inputBytes.length - off);
    for (let i = 0; i < n; i++) out[off + i] = inputBytes[off + i] ^ ks[i];
  }
  return out;
}

function trustedCircleBoxMac(macKey, { sellerPubkey, listingId, revision, expiresAt, nonceBytes, boxBytes }) {
  const idBytes = utf8ToBytes(listingId);
  return hmacSha256(
    macKey,
    concat(
      utf8ToBytes(TRUSTED_CIRCLE_BOX_DOMAIN),
      hexToBytes(sellerPubkey),
      u32be(idBytes.length),
      idBytes,
      u64be(revision),
      u64be(expiresAt),
      nonceBytes,
      u32be(boxBytes.length),
      boxBytes,
    ),
  );
}

export function validateTrustedCircleEnvelope(env) {
  if (!env || typeof env !== "object" || env.visibility !== "TrustedCircle") {
    throw new Error("TrustedCircle envelope required");
  }
  for (const k of Object.keys(env)) {
    if (!SEALED_ENVELOPE_KEYS.has(k)) {
      throw new Error(`unexpected field '${k}' in TrustedCircle envelope`);
    }
  }
  validateListingId(env.listingId);
  validatePubkeyHex(env.sellerPubkey);
  if (!Number.isSafeInteger(env.revision) || env.revision < 1) throw new Error("envelope revision");
  if (!Number.isSafeInteger(env.expiresAt) || env.expiresAt <= 0 || BigInt(env.expiresAt) > MAX_EXPIRY_UNIX) {
    throw new Error("envelope expiresAt");
  }
  if (typeof env.nonceHex !== "string" || !/^[0-9a-f]{32}$/.test(env.nonceHex)) {
    throw new Error("envelope nonceHex 16 bytes");
  }
  if (
    typeof env.sealedBoxHex !== "string" ||
    env.sealedBoxHex.length < 2 ||
    env.sealedBoxHex.length > MAX_SEALED_BOX_HEX_LEN ||
    env.sealedBoxHex.length % 2 !== 0 ||
    !/^[0-9a-f]+$/.test(env.sealedBoxHex)
  ) {
    throw new Error("envelope sealedBoxHex");
  }
  if (typeof env.macHex !== "string" || !/^[0-9a-f]{64}$/.test(env.macHex)) {
    throw new Error("envelope macHex 32 bytes");
  }
  return env;
}

export function trustedCircleEnvelopeDigest(env) {
  const idBytes = utf8ToBytes(env.listingId);
  const boxBytes = hexToBytes(env.sealedBoxHex);
  return sha256(
    concat(
      utf8ToBytes(TRUSTED_CIRCLE_ENVELOPE_DOMAIN),
      hexToBytes(env.sellerPubkey),
      u32be(idBytes.length),
      idBytes,
      u64be(env.revision),
      u64be(env.expiresAt),
      hexToBytes(env.nonceHex),
      u32be(boxBytes.length),
      boxBytes,
      hexToBytes(env.macHex),
    ),
  );
}

export function sealTrustedCircleListing(listing, privBytes, circleKeyHex) {
  const keyBytes = validateCircleKeyHex(circleKeyHex);
  const innerSigned = signListing({ ...listing, trustedCircle: true }, privBytes);
  const idBytes = utf8ToBytes(innerSigned.listingId);
  const nonceBytes = hmacSha256(
    keyBytes,
    concat(
      utf8ToBytes("Mastercoin/TrustedCircleBox/nonce\0"),
      hexToBytes(innerSigned.sellerPubkey),
      u32be(idBytes.length),
      idBytes,
      u64be(innerSigned.revision),
    ),
  ).subarray(0, 16);
  const { encKey, macKey } = trustedCircleSubkeys(keyBytes);
  const plainBytes = utf8ToBytes(JSON.stringify(innerSigned));
  const boxBytes = sha256CtrXor(encKey, nonceBytes, plainBytes);
  const macBytes = trustedCircleBoxMac(macKey, {
    sellerPubkey: innerSigned.sellerPubkey,
    listingId: innerSigned.listingId,
    revision: innerSigned.revision,
    expiresAt: innerSigned.expiresAt,
    nonceBytes,
    boxBytes,
  });
  const env = {
    visibility: "TrustedCircle",
    listingId: innerSigned.listingId,
    sellerPubkey: innerSigned.sellerPubkey,
    revision: innerSigned.revision,
    expiresAt: innerSigned.expiresAt,
    nonceHex: bytesToHex(nonceBytes),
    sealedBoxHex: bytesToHex(boxBytes),
    macHex: bytesToHex(macBytes),
  };
  const sig = bytesToHex(signEcdsaDer(privBytes, trustedCircleEnvelopeDigest(env)));
  return { ...env, sig };
}

export function verifyTrustedCircleEnvelope(env) {
  try {
    validateTrustedCircleEnvelope(env);
    if (typeof env.sig !== "string" || !env.sig.length) return false;
    return verifyEcdsaDer(
      hexToBytes(env.sellerPubkey),
      trustedCircleEnvelopeDigest(env),
      hexToBytes(env.sig),
    );
  } catch {
    return false;
  }
}

export function openTrustedCircleListing(env, circleKeyHex) {
  if (!verifyTrustedCircleEnvelope(env)) {
    throw new Error("invalid TrustedCircle envelope signature");
  }
  const keyBytes = validateCircleKeyHex(circleKeyHex);
  const { encKey, macKey } = trustedCircleSubkeys(keyBytes);
  const nonceBytes = hexToBytes(env.nonceHex);
  const boxBytes = hexToBytes(env.sealedBoxHex);
  const providedMac = hexToBytes(env.macHex);
  const expectedMac = trustedCircleBoxMac(macKey, {
    sellerPubkey: env.sellerPubkey,
    listingId: env.listingId,
    revision: env.revision,
    expiresAt: env.expiresAt,
    nonceBytes,
    boxBytes,
  });
  if (!ctEqBytes(providedMac, expectedMac)) {
    throw new Error("TrustedCircle MAC verification failed");
  }
  const plainBytes = sha256CtrXor(encKey, nonceBytes, boxBytes);
  const inner = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(plainBytes));
  if (
    !inner ||
    typeof inner !== "object" ||
    inner.trustedCircle !== true ||
    inner.listingId !== env.listingId ||
    inner.sellerPubkey !== env.sellerPubkey ||
    inner.revision !== env.revision ||
    inner.expiresAt !== env.expiresAt ||
    !verifyListing(inner)
  ) {
    throw new Error("TrustedCircle inner listing verification failed");
  }
  return sanitizedPublicListing(inner);
}

// ---- Federation: scatter-gather, dedupe, irrevocable tombstones, quarantine ----
function entryCanonical(entry) {
  return entry.visibility === "TrustedCircle"
    ? "tc:" + bytesToHex(trustedCircleEnvelopeDigest(entry))
    : "pub:" + listingCanonical(entry);
}

export function mergeIndexerResults(responses, opts = {}) {
  if (!Array.isArray(responses)) throw new Error("responses array");
  if (responses.length > MAX_RESPONSES) {
    throw new Error(`responses length ${responses.length} exceeds MAX_RESPONSES (${MAX_RESPONSES})`);
  }
  const now = opts.now ?? Math.floor(Date.now() / 1000);
  const quarantined = [];
  const qmap = new Map();
  const quarantine = (id, reason) => {
    if (!qmap.has(id)) qmap.set(id, []);
    if (!qmap.get(id).includes(reason)) qmap.get(id).push(reason);
  };

  for (const r of responses) {
    if (!r || typeof r !== "object" || typeof r.indexerId !== "string" || !r.indexerId.length || r.indexerId.length > 64) {
      throw new Error("invalid indexer response object");
    }
    const rListings = r.listings ?? [];
    const rTombstones = r.tombstones ?? [];
    if (!Array.isArray(rListings) || rListings.length > MAX_HITS_PER_RESPONSE) {
      throw new Error(`indexer '${r.indexerId}' listings exceeds MAX_HITS_PER_RESPONSE (${MAX_HITS_PER_RESPONSE})`);
    }
    if (!Array.isArray(rTombstones) || rTombstones.length > MAX_TOMBSTONES_PER_RESPONSE) {
      throw new Error(`indexer '${r.indexerId}' tombstones exceeds MAX_TOMBSTONES_PER_RESPONSE (${MAX_TOMBSTONES_PER_RESPONSE})`);
    }
  }

  // Verified tombstones keyed strictly by `${sellerPubkey}:${listingId}` (never bare listingId).
  const tomb = new Map();
  for (const r of responses) {
    for (const t of (r.tombstones || [])) {
      if (!verifyTombstone(t)) {
        quarantine(r.indexerId, "forged-tombstone");
        continue;
      }
      const key = `${t.sellerPubkey}:${t.listingId}`;
      const prev = tomb.get(key);
      if (!prev || t.revision > prev.revision) {
        tomb.set(key, {
          listingId: t.listingId,
          kind: t.kind,
          revision: t.revision,
          sellerPubkey: t.sellerPubkey,
          sig: t.sig,
        });
      }
    }
  }

  const best = new Map();
  const seenOnByKey = new Map();
  let duplicatesRemoved = 0;
  for (const r of responses) {
    for (const l of (r.listings || [])) {
      if (!l || typeof l !== "object") {
        quarantine(r.indexerId, "forged-signature-or-tampered-price");
        continue;
      }
      // Expired listings dropped without quarantine.
      if (Number.isSafeInteger(l.expiresAt) && l.expiresAt > 0 && l.expiresAt < now) continue;

      let cleanEntry;
      if (l.visibility === "TrustedCircle") {
        if (!verifyTrustedCircleEnvelope(l)) {
          quarantine(r.indexerId, "forged-signature-or-tampered-price");
          continue;
        }
        cleanEntry = {
          visibility: "TrustedCircle",
          listingId: l.listingId,
          sellerPubkey: l.sellerPubkey,
          revision: l.revision,
          expiresAt: l.expiresAt,
          nonceHex: l.nonceHex,
          sealedBoxHex: l.sealedBoxHex,
          macHex: l.macHex,
          sig: l.sig,
        };
      } else {
        if (l.trustedCircle === true) {
          quarantine(r.indexerId, "unsealed-trusted-circle-listing");
          continue;
        }
        if (!verifyListing(l)) {
          quarantine(r.indexerId, "forged-signature-or-tampered-price");
          continue;
        }
        cleanEntry = sanitizedPublicListing(l);
      }

      const key = `${cleanEntry.sellerPubkey}:${cleanEntry.listingId}`;
      const t = tomb.get(key);
      // Tombstones are irrevocable per FREEBAY-MARKETPLACE-SPEC.md §2.2:
      // once a valid seller-signed tombstone exists for (sellerPubkey, listingId),
      // no listing (even higher revision) from that seller/ID can resurrect it.
      if (t) {
        quarantine(
          r.indexerId,
          cleanEntry.revision > t.revision
            ? "irrevocable-tombstone-resurrection"
            : "censored-tombstone-stale-listing",
        );
        continue;
      }

      if (!seenOnByKey.has(key)) seenOnByKey.set(key, new Set());
      const prev = best.get(key);
      if (prev) {
        duplicatesRemoved++;
        if (cleanEntry.revision > prev.revision) {
          best.set(key, cleanEntry);
          seenOnByKey.set(key, new Set([r.indexerId]));
        } else if (
          cleanEntry.revision === prev.revision &&
          entryCanonical(cleanEntry) !== entryCanonical(prev)
        ) {
          quarantine(r.indexerId, "conflicting-revision");
        } else if (cleanEntry.revision === prev.revision) {
          seenOnByKey.get(key).add(r.indexerId);
        }
      } else {
        best.set(key, cleanEntry);
        seenOnByKey.get(key).add(r.indexerId);
      }
    }
  }

  for (const [indexerId, reasons] of qmap) quarantined.push({ indexerId, reasons });
  const seenOn = Object.create(null);
  for (const [key, set] of seenOnByKey) {
    seenOn[key] = [...set].sort();
  }
  return {
    listings: [...best.values()],
    seenOn,
    tombstonesApplied: [...tomb.values()],
    quarantined,
    duplicatesRemoved,
  };
}

function normalizeSellerSet(input) {
  const out = new Set();
  if (!input) return out;
  if (input instanceof Set || Array.isArray(input)) {
    for (const v of input) {
      if (typeof v === "string" && v.length > 0) out.add(v);
    }
    return out;
  }
  if (typeof input === "object") {
    for (const k of Object.keys(input)) {
      if (Object.prototype.hasOwnProperty.call(input, k) && input[k] === true) out.add(k);
    }
  }
  return out;
}

function lookupSeenOn(seenOnMap, entry) {
  if (Array.isArray(entry && entry.seenOn)) return entry.seenOn;
  if (!seenOnMap || !entry) return [];
  const key = `${entry.sellerPubkey}:${entry.listingId}`;
  if (seenOnMap instanceof Map) return seenOnMap.get(key) || [];
  if (typeof seenOnMap === "object" && Object.prototype.hasOwnProperty.call(seenOnMap, key)) {
    return Array.isArray(seenOnMap[key]) ? seenOnMap[key] : [];
  }
  return [];
}

function hasCtrlChars(s) {
  return /[\x00-\x1f\x7f]/.test(s);
}

function parseExactU64(val, field) {
  let v;
  if (typeof val === "bigint") {
    v = val;
  } else if (typeof val === "string") {
    if (!isCanonicalDecimalStr(val)) throw new Error(`${field} must be canonical decimal integer`);
    v = BigInt(val);
  } else if (typeof val === "number") {
    if (!Number.isSafeInteger(val) || val < 1) throw new Error(`${field} must be positive safe integer`);
    v = BigInt(val);
  } else {
    throw new Error(`${field} must be a positive integer`);
  }
  if (v < 1n || v > 0xffffffffffffffffn) {
    throw new Error(`${field} out of u64 range`);
  }
  return v;
}

export function encodeDcanRecordAnchor({
  epochSeq,
  entryCount = 1,
  chainHashHex,
  profile = DCAN_RECORD_PROFILE,
} = {}) {
  const epochBig = parseExactU64(epochSeq, "epochSeq");
  if (!Number.isSafeInteger(entryCount) || entryCount < 1 || entryCount > 50000) {
    throw new Error("DCAN entryCount must be an integer in 1..=50000");
  }
  if (typeof chainHashHex !== "string" || !/^[0-9a-f]{64}$/.test(chainHashHex)) {
    throw new Error("chainHashHex must be 64 lowercase hex chars");
  }
  if (typeof profile !== "string" || profile.length === 0 || profile.length > 256 || hasCtrlChars(profile)) {
    throw new Error("DCAN profile must be a non-empty printable string (<= 256 chars)");
  }
  const merkleRootBytes = sha256(concat(utf8ToBytes(DCAN_MERKLE_LEAF_PREFIX), utf8ToBytes(chainHashHex)));
  if (merkleRootBytes.every((b) => b === 0)) {
    throw new Error("DCAN merkleRoot must not be all zeros");
  }
  const profileDigest16 = sha256(utf8ToBytes(profile)).subarray(0, 16);
  const out = new Uint8Array(DCAN_ANCHOR_BYTES);
  out[0] = 0x44; // D
  out[1] = 0x43; // C
  out[2] = 0x41; // A
  out[3] = 0x4e; // N
  out[4] = 1;
  out.set(u64be(epochBig), 5);
  out.set(u32be(entryCount), 13);
  out.set(merkleRootBytes, 17);
  out.set(profileDigest16, 49);
  return {
    dcanHex: bytesToHex(out),
    merkleRootHex: bytesToHex(merkleRootBytes),
    profileDigestHex: bytesToHex(profileDigest16),
    epochSeq: epochBig.toString(),
    entryCount,
    profile,
  };
}

export function verifyDcanRecordProvenance(record, expectedSellerPubkey = null) {
  const activeHolds = [];
  const rejectedReleases = [];
  try {
    if (!record || typeof record !== "object" || Array.isArray(record)) {
      return { ok: false, verified: false, legalHoldActive: false, code: "deny/malformed_record", error: "record must be an object", activeHolds, rejectedReleases };
    }
    const vaultId = record.vaultId;
    if (typeof vaultId !== "string" || vaultId.length === 0 || vaultId.length > 128 || hasCtrlChars(vaultId)) {
      return { ok: false, verified: false, legalHoldActive: false, code: "deny/invalid_vault_id", error: "invalid vaultId", activeHolds, rejectedReleases };
    }
    if (typeof record.dcanHex !== "string" || record.dcanHex.length !== DCAN_ANCHOR_BYTES * 2 || !/^[0-9a-f]+$/.test(record.dcanHex)) {
      return { ok: false, verified: false, legalHoldActive: false, code: "deny/invalid_dcan_anchor", error: "dcanHex must be 130 lowercase hex chars", activeHolds, rejectedReleases };
    }
    const raw = hexToBytes(record.dcanHex);
    if (raw[0] !== 0x44 || raw[1] !== 0x43 || raw[2] !== 0x41 || raw[3] !== 0x4e || raw[4] !== 1) {
      return { ok: false, verified: false, legalHoldActive: false, code: "deny/invalid_dcan_anchor", error: "invalid DCAN v1 magic or version", activeHolds, rejectedReleases };
    }
    const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
    const epochSeq = view.getBigUint64(5, false);
    const entryCount = view.getUint32(13, false);
    if (epochSeq < 1n || entryCount !== 1) {
      return { ok: false, verified: false, legalHoldActive: false, code: "deny/invalid_dcan_anchor", error: "DCAN epochSeq must be >= 1 and entryCount must be 1", activeHolds, rejectedReleases };
    }
    const rootBytes = raw.subarray(17, 49);
    if (rootBytes.every((b) => b === 0)) {
      return { ok: false, verified: false, legalHoldActive: false, code: "deny/invalid_dcan_anchor", error: "zero DCAN merkleRoot", activeHolds, rejectedReleases };
    }
    if (typeof record.chainHashHex !== "string" || !/^[0-9a-f]{64}$/.test(record.chainHashHex)) {
      return { ok: false, verified: false, legalHoldActive: false, code: "deny/invalid_chain_hash", error: "chainHashHex must be 64 lowercase hex chars", activeHolds, rejectedReleases };
    }
    const expectedRoot = sha256(concat(utf8ToBytes(DCAN_MERKLE_LEAF_PREFIX), utf8ToBytes(record.chainHashHex)));
    if (!ctEqBytes(rootBytes, expectedRoot)) {
      return { ok: false, verified: false, legalHoldActive: false, code: "deny/merkle_mismatch", error: "DCAN merkleRoot does not match chainHashHex", activeHolds, rejectedReleases };
    }
    const profile = record.profile ?? DCAN_RECORD_PROFILE;
    if (typeof profile !== "string" || profile.length === 0 || profile.length > 256 || hasCtrlChars(profile)) {
      return { ok: false, verified: false, legalHoldActive: false, code: "deny/invalid_profile", error: "invalid DCAN profile", activeHolds, rejectedReleases };
    }
    const expectedDigest = sha256(utf8ToBytes(profile)).subarray(0, 16);
    if (!ctEqBytes(raw.subarray(49, 65), expectedDigest)) {
      return { ok: false, verified: false, legalHoldActive: false, code: "deny/profile_mismatch", error: "DCAN profileDigest mismatch", activeHolds, rejectedReleases };
    }
    if (record.vaultStatus !== "Active") {
      return { ok: false, verified: false, legalHoldActive: false, code: "deny/vault_not_active", error: "vaultStatus must be Active", activeHolds, rejectedReleases };
    }
    if (expectedSellerPubkey !== null && expectedSellerPubkey !== undefined) {
      validatePubkeyHex(expectedSellerPubkey);
      if (typeof record.ownerPubkey !== "string") {
        return { ok: false, verified: false, legalHoldActive: false, code: "deny/owner_mismatch", error: "missing ownerPubkey", activeHolds, rejectedReleases };
      }
      validatePubkeyHex(record.ownerPubkey);
      if (!ctEqBytes(hexToBytes(record.ownerPubkey), hexToBytes(expectedSellerPubkey))) {
        return { ok: false, verified: false, legalHoldActive: false, code: "deny/owner_mismatch", error: "ownerPubkey mismatch", activeHolds, rejectedReleases };
      }
    }

    const holds = Array.isArray(record.legalHolds) ? record.legalHolds : [];
    const releases = Array.isArray(record.holdReleases) ? record.holdReleases : [];
    for (const hold of holds) {
      if (!hold || typeof hold !== "object") {
        return { ok: false, verified: false, legalHoldActive: true, code: "deny/malformed_hold", error: "malformed legal hold", activeHolds, rejectedReleases };
      }
      if (hold.vaultId !== vaultId) {
        return { ok: false, verified: false, legalHoldActive: true, code: "deny/cross_vault_hold", error: "legal hold vaultId mismatch", activeHolds, rejectedReleases };
      }
      if (typeof hold.holdId !== "string" || !hold.holdId.length || typeof hold.placedBy !== "string" || !hold.placedBy.length || hasCtrlChars(hold.placedBy)) {
        return { ok: false, verified: false, legalHoldActive: true, code: "deny/malformed_hold", error: "hold missing holdId or placedBy", activeHolds, rejectedReleases };
      }
      const placedUnix = parseExactU64(hold.placedUnix, "placedUnix");
      let cleared = false;
      for (const rel of releases) {
        if (!rel || typeof rel !== "object" || rel.holdId !== hold.holdId) continue;
        if (rel.vaultId !== hold.vaultId) {
          rejectedReleases.push({ holdId: hold.holdId, reason: "cross_vault_release" });
          continue;
        }
        if (typeof rel.releasedBy !== "string" || !ctEqBytes(utf8ToBytes(rel.releasedBy), utf8ToBytes(hold.placedBy))) {
          rejectedReleases.push({ holdId: hold.holdId, reason: "stranger_release_denied" });
          continue;
        }
        let releasedUnix;
        try {
          releasedUnix = parseExactU64(rel.releasedUnix, "releasedUnix");
        } catch {
          rejectedReleases.push({ holdId: hold.holdId, reason: "invalid_release_timestamp" });
          continue;
        }
        if (releasedUnix < placedUnix) {
          rejectedReleases.push({ holdId: hold.holdId, reason: "release_before_hold" });
          continue;
        }
        cleared = true;
        break;
      }
      if (!cleared) {
        activeHolds.push({ holdId: hold.holdId, vaultId: hold.vaultId, placedBy: hold.placedBy });
      }
    }
    if (activeHolds.length > 0) {
      return {
        ok: false,
        verified: false,
        legalHoldActive: true,
        code: "deny/legal_hold_active",
        error: `deny/legal_hold_active: ${activeHolds.length} active hold(s)`,
        vaultId,
        profile,
        epochSeq: epochSeq.toString(),
        dcanHex: record.dcanHex,
        merkleRootHex: bytesToHex(rootBytes),
        activeHolds,
        rejectedReleases,
      };
    }
    return {
      ok: true,
      verified: true,
      legalHoldActive: false,
      code: null,
      error: null,
      vaultId,
      profile,
      epochSeq: epochSeq.toString(),
      dcanHex: record.dcanHex,
      merkleRootHex: bytesToHex(rootBytes),
      activeHolds: [],
      rejectedReleases,
    };
  } catch (err) {
    return {
      ok: false,
      verified: false,
      legalHoldActive: false,
      code: "deny/dcan_anchor",
      error: err instanceof Error ? err.message : String(err),
      activeHolds,
      rejectedReleases,
    };
  }
}

function lookupRecordState(recordStates, entry) {
  if (!recordStates || !entry || typeof entry.sellerPubkey !== "string" || typeof entry.listingId !== "string") {
    return null;
  }
  const key = `${entry.sellerPubkey}:${entry.listingId}`;
  const raw = recordStates instanceof Map
    ? recordStates.get(key)
    : (typeof recordStates === "object" && Object.prototype.hasOwnProperty.call(recordStates, key))
      ? recordStates[key]
      : null;
  if (!raw || typeof raw !== "object") return null;
  if (typeof raw.dcanHex === "string" && raw.verified === undefined) {
    return verifyDcanRecordProvenance(raw, entry.sellerPubkey);
  }
  return {
    verified: raw.verified === true,
    legalHoldActive: raw.legalHoldActive === true,
    vaultId: typeof raw.vaultId === "string" ? raw.vaultId : null,
    profile: typeof raw.profile === "string" ? raw.profile : DCAN_RECORD_PROFILE,
    epochSeq: raw.epochSeq !== undefined && raw.epochSeq !== null ? String(raw.epochSeq) : null,
    dcanHex: typeof raw.dcanHex === "string" ? raw.dcanHex : null,
  };
}

export function scoreSorters(responses, merged, opts = {}) {
  if (!Array.isArray(responses)) throw new Error("responses array");
  const revoked = normalizeSellerSet(opts.revokedSellers);
  const recordStates = opts.recordStates || null;
  const qMap = new Map();
  for (const q of (merged && Array.isArray(merged.quarantined) ? merged.quarantined : [])) {
    qMap.set(q.indexerId, Array.isArray(q.reasons) ? [...q.reasons] : []);
  }
  const allListings = merged && Array.isArray(merged.listings) ? merged.listings : [];
  const seenOnMap = merged && merged.seenOn ? merged.seenOn : null;
  const nonRevokedListings = allListings.filter((l) => {
    if (revoked.has(l.sellerPubkey)) return false;
    const rec = lookupRecordState(recordStates, l);
    if (rec && rec.legalHoldActive) return false;
    return true;
  });
  const tombKeySet = new Set(
    (merged && Array.isArray(merged.tombstonesApplied) ? merged.tombstonesApplied : []).map(
      (t) => `${t.sellerPubkey}:${t.listingId}`,
    ),
  );

  const ids = new Set();
  const respById = new Map();
  for (const r of responses) {
    if (!r || typeof r.indexerId !== "string" || !r.indexerId.length) continue;
    ids.add(r.indexerId);
    if (!respById.has(r.indexerId)) respById.set(r.indexerId, r);
  }
  for (const qId of qMap.keys()) ids.add(qId);

  const rows = [];
  for (const indexerId of ids) {
    const reasons = qMap.get(indexerId) ? [...qMap.get(indexerId)] : [];
    let verifiedCount = 0;
    let omissionCount = 0;
    for (const l of nonRevokedListings) {
      const seen = lookupSeenOn(seenOnMap, l);
      if (seen.includes(indexerId)) {
        verifiedCount += 1;
      } else {
        omissionCount += 1;
      }
    }

    const r = respById.get(indexerId);
    let tombstonesSupplied = 0;
    if (r && Array.isArray(r.tombstones)) {
      const seenTombs = new Set();
      for (const t of r.tombstones) {
        if (!t || typeof t !== "object") continue;
        const tk = `${t.sellerPubkey}:${t.listingId}`;
        if (tombKeySet.has(tk) && !seenTombs.has(tk)) {
          seenTombs.add(tk);
          tombstonesSupplied += 1;
        }
      }
    }

    let revokedSellerExposure = 0;
    let legalHoldExposure = 0;
    if (r && Array.isArray(r.listings)) {
      const seenRev = new Set();
      const seenHeld = new Set();
      for (const l of r.listings) {
        if (l && typeof l.sellerPubkey === "string" && revoked.has(l.sellerPubkey)) {
          const rk = `${l.sellerPubkey}:${l.listingId}`;
          if (!seenRev.has(rk)) {
            seenRev.add(rk);
            revokedSellerExposure += 1;
          }
        }
        const rec = lookupRecordState(recordStates, l);
        if (rec && rec.legalHoldActive) {
          const hk = `${l.sellerPubkey}:${l.listingId}`;
          if (!seenHeld.has(hk)) {
            seenHeld.add(hk);
            legalHoldExposure += 1;
          }
        }
      }
    }
    if (legalHoldExposure > 0 && !reasons.includes("legal-hold-suppression")) {
      reasons.push("legal-hold-suppression");
    }

    const quarantined = reasons.length > 0;
    const honestyScore = quarantined
      ? 0
      : Math.max(0, Math.min(100, 100 - revokedSellerExposure * 10 - Math.min(15, omissionCount * 5)));

    rows.push({
      indexerId,
      honestyScore,
      quarantined,
      reasons,
      verifiedCount,
      omissionCount,
      tombstonesSupplied,
      revokedSellerExposure,
      legalHoldExposure,
    });
  }

  rows.sort((a, b) => {
    if (a.quarantined !== b.quarantined) return a.quarantined ? 1 : -1;
    if (b.honestyScore !== a.honestyScore) return b.honestyScore - a.honestyScore;
    if (b.verifiedCount !== a.verifiedCount) return b.verifiedCount - a.verifiedCount;
    if (b.tombstonesSupplied !== a.tombstonesSupplied) return b.tombstonesSupplied - a.tombstonesSupplied;
    return a.indexerId.localeCompare(b.indexerId);
  });
  return rows;
}

function isBlockedWalletHost(hostname) {
  const h = hostname.toLowerCase();
  if (h === "localhost" || h === "127.0.0.1") return false;
  if (h.startsWith("[") || h.includes(":")) return true;
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(h)) return true;
  if (h.endsWith(".local") || h.endsWith(".internal") || h.endsWith(".localhost")) return true;
  return false;
}

export function buildWalletHandoffUrl(uri, walletBaseUrl = "https://wallet.mastercoin.org") {
  if (typeof uri !== "string" || uri.length === 0 || uri.length > 2048 || /[\x00-\x1f\x7f]/.test(uri)) {
    throw new Error("Invalid commerce URI for wallet handoff");
  }
  if (
    !uri.startsWith("mastercoin://pay?") &&
    !uri.startsWith("mastercoin://escrow?") &&
    !uri.startsWith("mastercoin-draft://pay?")
  ) {
    throw new Error("Unsupported URI scheme for wallet handoff");
  }
  if (typeof walletBaseUrl !== "string" || walletBaseUrl.trim().length === 0) {
    throw new Error("Invalid wallet base URL");
  }
  const baseTrim = walletBaseUrl.trim();
  if (/[\x00-\x1f\x7f\\]/.test(baseTrim)) {
    throw new Error("Invalid characters in wallet base URL");
  }
  let parsed;
  try {
    parsed = new URL(baseTrim);
  } catch {
    throw new Error("Malformed wallet base URL");
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new Error("Wallet base URL must not contain userinfo, query, or fragment");
  }
  const host = parsed.hostname.toLowerCase();
  const isLoopback = host === "127.0.0.1" || host === "localhost";
  if (parsed.protocol === "http:") {
    if (!isLoopback) {
      throw new Error("Plaintext http:// wallet base URL allowed only on loopback (127.0.0.1/localhost)");
    }
  } else if (parsed.protocol === "https:") {
    if (isBlockedWalletHost(host)) {
      throw new Error(`Disallowed private or literal IP wallet host '${host}'`);
    }
  } else {
    throw new Error(`Disallowed wallet URL scheme '${parsed.protocol}'`);
  }
  const basePath = parsed.pathname.replace(/\/+$/, "");
  const normalized = `${parsed.protocol}//${parsed.host}${basePath}`;
  return `${normalized}/#commerce=${encodeURIComponent(uri)}`;
}

function lookupLocalWotTrust(wotScores, sellerPubkey) {
  if (!wotScores) return { verifiedBy: 0, trades: 0 };
  const entry = wotScores instanceof Map
    ? wotScores.get(sellerPubkey)
    : Object.prototype.hasOwnProperty.call(wotScores, sellerPubkey)
      ? wotScores[sellerPubkey]
      : null;
  if (!entry || typeof entry !== "object") return { verifiedBy: 0, trades: 0 };
  const verifiedBy = Number.isSafeInteger(entry.verifiedBy) && entry.verifiedBy >= 0 ? entry.verifiedBy : 0;
  const trades = Number.isSafeInteger(entry.trades) && entry.trades >= 0 ? entry.trades : 0;
  return { verifiedBy, trades };
}

export function publicView(l, { circleKeyHex = null, wotScores = null } = {}) {
  if (!l || typeof l !== "object") return null;
  let item;
  if (l.visibility === "TrustedCircle") {
    if (!circleKeyHex) return null;
    try {
      item = openTrustedCircleListing(l, circleKeyHex);
    } catch {
      return null;
    }
  } else {
    if (l.trustedCircle) return null;
    item = l;
  }
  // Trust is derived strictly from the local buyer wotScores map — never from unsigned indexer fields.
  return {
    listingId: item.listingId,
    title: item.title,
    category: item.category,
    priceAtomic: String(item.priceAtomic),
    zip3: item.zip3,
    geohash: item.geohash || "",
    delivery: item.delivery,
    revision: item.revision,
    expiresAt: item.expiresAt,
    endsAt: item.endsAt === undefined ? item.expiresAt : item.endsAt,
    photoHash: item.photoHash,
    sellerPubkey: item.sellerPubkey,
    trustedCircle: !!item.trustedCircle,
    trust: lookupLocalWotTrust(wotScores, item.sellerPubkey),
    sig: item.sig,
    ...(Array.isArray(l.seenOn) ? { seenOn: [...l.seenOn] } : {}),
  };
}

export function filterListings(listings, f = {}) {
  const max = f.maxPriceAtomic !== undefined && f.maxPriceAtomic !== "" && f.maxPriceAtomic !== null
    ? parsePriceAtomic(f.maxPriceAtomic)
    : null;
  if (f.zip3) validateZip3(f.zip3);
  if (f.geohash) validateGeohash(f.geohash);
  const revoked = normalizeSellerSet(f.revokedSellers);
  const recordStates = f.recordStates || null;
  const recordVerifiedOnly = f.recordVerifiedOnly === true;
  const enabledIdx =
    f.enabledIndexers === undefined || f.enabledIndexers === null
      ? null
      : normalizeSellerSet(f.enabledIndexers);
  const out = [];
  for (const l of listings) {
    const v = publicView(l, { circleKeyHex: f.circleKeyHex || null, wotScores: f.wotScores || null });
    if (!v) continue;
    if (revoked.has(v.sellerPubkey)) continue;
    const rec = lookupRecordState(recordStates, v);
    if (rec && rec.legalHoldActive) continue;
    if (recordVerifiedOnly && !(rec && rec.verified)) continue;
    if (rec && rec.verified) {
      v.recordProvenance = {
        verified: true,
        vaultId: rec.vaultId,
        profile: rec.profile,
        epochSeq: rec.epochSeq,
        dcanHex: rec.dcanHex,
      };
    }
    const seenOn = lookupSeenOn(f.seenOnByKey, l);
    if (enabledIdx !== null) {
      if (!seenOn.some((id) => enabledIdx.has(id))) continue;
    }
    if (seenOn.length > 0 && !v.seenOn) v.seenOn = [...seenOn];
    if (
      f.query &&
      !(
        v.title.toLowerCase().includes(String(f.query).toLowerCase()) ||
        v.category.includes(String(f.query).toLowerCase())
      )
    ) {
      continue;
    }
    if (f.category && v.category !== f.category) continue;
    if (max !== null && BigInt(v.priceAtomic) > max) continue;
    if (f.zip3 && v.zip3 !== f.zip3) continue;
    if (f.geohash && !v.geohash.startsWith(f.geohash)) continue;
    if (f.delivery && v.delivery !== f.delivery) continue;
    out.push(v);
  }
  const sort = f.sort || "trust";
  if (sort === "price") {
    out.sort((a, b) => (BigInt(a.priceAtomic) < BigInt(b.priceAtomic) ? -1 : BigInt(a.priceAtomic) > BigInt(b.priceAtomic) ? 1 : 0));
  } else if (sort === "ending") {
    out.sort((a, b) => a.endsAt - b.endsAt);
  } else {
    out.sort((a, b) => (b.trust.verifiedBy - a.trust.verifiedBy) || (b.trust.trades - a.trust.trades));
  }
  return out;
}

export function trustStrip(l, wotScores = null) {
  const t = wotScores ? lookupLocalWotTrust(wotScores, l.sellerPubkey) : (l.trust || { verifiedBy: 0, trades: 0 });
  return `Verified by ${t.verifiedBy} people in your network \u00b7 ${t.trades} trades \u00b7 0% Direct Pay`;
}

export function deliveryLabel(d) {
  return d === "pickup" ? "Local Pickup \u00b7 Doorstep QR" : d === "same-day" ? "Same-Day 3PL" : "Shipped";
}

// ---- Commerce link (commerce_link.rs parity) ----
export function commerceLinkChecksum(payload) {
  return bytesToHex(sha256(concat(utf8ToBytes(COMMERCE_URI_CS_DOMAIN), utf8ToBytes(payload))).subarray(0, 4));
}

const isToken = (s, m = 32) => typeof s === "string" && s.length > 0 && s.length <= m && /^[A-Za-z0-9._:-]+$/.test(s);

function isValidV3OnionEp(ep) {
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

export function buildCommerceLinkUri(opts) {
  if (!opts || typeof opts !== "object") throw new Error("commerce link options required");
  const kind = opts.kind || "pay";
  if (kind !== "pay" && kind !== "escrow") throw new Error("kind pay|escrow");
  validatePubkeyHex(opts.pk);
  if (!isToken(opts.asset)) throw new Error("asset token");
  const amt = parsePriceAtomic(opts.amt);
  if (!["mainnet", "signet", "regtest"].includes(opts.net)) throw new Error("net");
  let rails;
  if (Array.isArray(opts.rails)) {
    rails = opts.rails;
  } else if (typeof opts.rails === "string") {
    rails = opts.rails.split(",");
  } else {
    throw new Error("rails 1..16 unique tokens");
  }
  if (!rails.length || rails.length > 16 || rails.some((r) => !isToken(r)) || new Set(rails).size !== rails.length) {
    throw new Error("rails 1..16 unique tokens");
  }
  const exp = parseExpiryUnix(opts.exp);
  let body = `mastercoin://${kind}?pk=${opts.pk}&asset=${opts.asset}&amt=${amt}&net=${opts.net}&rails=${rails.join(",")}&exp=${exp}`;
  if (opts.onion !== undefined && opts.onion !== null && opts.onion !== "") {
    if (!isValidV3OnionEp(opts.onion)) throw new Error("invalid v3 onion endpoint");
    body += `&onion=${opts.onion}`;
  }
  if (opts.memo !== undefined && opts.memo !== null && opts.memo !== "") {
    if (typeof opts.memo !== "string" || !/^[0-9a-f]{64}$/.test(opts.memo)) throw new Error("memo hash");
    body += `&memo=${opts.memo}`;
  }
  if (kind === "escrow") {
    validatePubkeyHex(opts.arb);
    if (opts.arb === opts.pk) throw new Error("arb distinct pubkey");
    if (!Number.isSafeInteger(opts.to) || opts.to < ESCROW_TIMEOUT_MIN_BLOCKS || opts.to > ESCROW_TIMEOUT_MAX_BLOCKS) {
      throw new Error("to 6..100800");
    }
    if (!Number.isSafeInteger(opts.fee) || opts.fee < 0 || opts.fee > ESCROW_FEE_MAX_BPS) {
      throw new Error("fee 0..1000");
    }
    body += `&arb=${opts.arb}&to=${opts.to}&fee=${opts.fee}`;
  } else if (opts.arb !== undefined || opts.to !== undefined || opts.fee !== undefined) {
    throw new Error("escrow terms not on pay");
  }
  let signed = false;
  if (opts.sig !== undefined && opts.sig !== null && opts.sig !== "") {
    validateBip66LowSDerHex(opts.sig);
    body += `&sig=${opts.sig}`;
    signed = true;
  }
  const cs = commerceLinkChecksum(body);
  const uri = body + `&cs=${cs}`;
  if (uri.length > MAX_URI_LEN) throw new Error("uri >2048");
  return { uri, checksum: cs, signed };
}

export function verifyCommerceLinkChecksum(uri) {
  if (typeof uri !== "string" || uri.length > MAX_URI_LEN || !/^[\x21-\x7e]+$/.test(uri)) {
    throw new Error("uri ascii/length");
  }
  let kind, prefix;
  if (uri.startsWith("mastercoin://pay?")) {
    kind = "pay";
    prefix = "mastercoin://pay?";
  } else if (uri.startsWith("mastercoin://escrow?")) {
    kind = "escrow";
    prefix = "mastercoin://escrow?";
  } else {
    throw new Error("scheme");
  }

  const idx = uri.lastIndexOf("&cs=");
  if (idx < 0) throw new Error("missing cs");
  const cs = uri.slice(idx + 4);
  if (!/^[0-9a-f]{8}$/.test(cs)) throw new Error("cs hex");
  const expectedCs = commerceLinkChecksum(uri.slice(0, idx));
  if (!ctEqBytes(hexToBytes(cs), hexToBytes(expectedCs))) {
    throw new Error("checksum mismatch");
  }

  const query = uri.slice(prefix.length);
  const seen = new Set();
  const params = Object.create(null);
  let lastRank = -1;
  let lastKey = "";
  for (const pair of query.split("&")) {
    const eq = pair.indexOf("=");
    if (eq <= 0) throw new Error("malformed query parameter");
    const k = pair.slice(0, eq);
    const v = pair.slice(eq + 1);
    if (!v || v.includes("=")) throw new Error(`malformed value in param '${k}'`);
    if (seen.has(k)) throw new Error(`duplicate commerce URI param '${k}'`);
    const rank = Object.prototype.hasOwnProperty.call(COMMERCE_PARAM_RANK, k) ? COMMERCE_PARAM_RANK[k] : undefined;
    if (rank === undefined) throw new Error(`unknown commerce URI param '${k}'`);
    if (lastRank !== -1 && rank <= lastRank) throw new Error("commerce URI params not in canonical order");
    seen.add(k);
    lastRank = rank;
    lastKey = k;
    params[k] = v;
  }
  if (lastKey !== "cs") throw new Error("commerce URI checksum param 'cs' must be last");

  if (!params.pk) throw new Error("missing pk");
  validatePubkeyHex(params.pk);
  if (!params.asset || !isToken(params.asset)) throw new Error("invalid asset");
  if (!params.amt) throw new Error("missing amt");
  parsePriceAtomic(params.amt);
  if (!["mainnet", "signet", "regtest"].includes(params.net)) throw new Error("invalid net");
  if (!params.rails) throw new Error("missing rails");
  const rails = params.rails.split(",");
  if (!rails.length || rails.length > 16 || rails.some((r) => !isToken(r)) || new Set(rails).size !== rails.length) {
    throw new Error("invalid rails");
  }
  if (!params.exp) throw new Error("missing exp");
  if (!isCanonicalDecimalStr(params.exp)) throw new Error("non-canonical exp");
  parseExpiryUnix(params.exp);

  if (params.onion !== undefined && !isValidV3OnionEp(params.onion)) {
    throw new Error("invalid onion");
  }
  if (params.memo !== undefined && !/^[0-9a-f]{64}$/.test(params.memo)) {
    throw new Error("invalid memo");
  }

  if (kind === "escrow") {
    if (!params.arb || !params.to || !params.fee) throw new Error("missing escrow params (arb/to/fee)");
    validatePubkeyHex(params.arb);
    if (params.arb === params.pk) throw new Error("arb must differ from pk");
    parseCanonicalDecimalRange(params.to, ESCROW_TIMEOUT_MIN_BLOCKS, ESCROW_TIMEOUT_MAX_BLOCKS, "to");
    parseCanonicalDecimalRange(params.fee, 0, ESCROW_FEE_MAX_BPS, "fee");
  } else {
    if (params.arb !== undefined || params.to !== undefined || params.fee !== undefined) {
      throw new Error("escrow params (arb/to/fee) not allowed on pay link");
    }
  }

  let signed = false;
  if (params.sig !== undefined) {
    validateBip66LowSDerHex(params.sig);
    signed = true;
  }

  return { ok: true, kind, signed, checksum: cs };
}

// ---- Seller actions & Doorstep QR Meetup Mode (subscriptions.rs parity) ----
export function buildMessagePreview(l, buyerPubkey, text) {
  validatePubkeyHex(buyerPubkey);
  const clean = cleanText(text || "Hi, is this available?", 500, "message");
  // MSCM1 preview: no email/phone fields exist in this object by construction.
  return {
    scheme: "MSCM1",
    listingId: l.listingId,
    toSellerPubkey: l.sellerPubkey,
    fromBuyerPubkey: buyerPubkey,
    ciphertextPreview: "hybrid-PQ encrypted inquiry (preview only, not sent)",
    plaintextLength: clean.length,
  };
}

export function doorstepQrChecksum(txidHex, tranche, secretHex) {
  if (typeof txidHex !== "string" || !/^[0-9a-f]{64}$/.test(txidHex)) {
    throw new Error("txid must be 64 lowercase hex chars");
  }
  if (!Number.isSafeInteger(tranche) || tranche < 0 || tranche > 0xffffffff) {
    throw new Error("tranche must be u32 integer");
  }
  if (typeof secretHex !== "string" || !/^[0-9a-f]{64}$/.test(secretHex)) {
    throw new Error("secret must be 64 lowercase hex chars");
  }
  const secretBytes = hexToBytes(secretHex);
  const d = b2i(secretBytes);
  if (d < 1n || d >= N) throw new Error("delivery secret out of secp256k1 scalar range");
  return bytesToHex(
    sha256(concat(utf8ToBytes(DOORSTEP_QR_DOMAIN), hexToBytes(txidHex), u32be(tranche), secretBytes)),
  );
}

export function buildDoorstepPayload({ txid, tranche = 0, secret }) {
  if (typeof txid !== "string" || !/^[0-9a-f]{64}$/.test(txid)) {
    throw new Error("txid must be 64 lowercase hex chars");
  }
  if (!Number.isSafeInteger(tranche) || tranche < 0 || tranche > 0xffffffff) {
    throw new Error("tranche must be u32 integer");
  }
  const secretBytes = secret instanceof Uint8Array ? secret : hexToBytes(secret);
  if (secretBytes.length !== 32) throw new Error("delivery secret must be 32 bytes");
  const secretHex = bytesToHex(secretBytes);
  const deliveryPoint = scalarMulG(secretBytes);
  const checksum = doorstepQrChecksum(txid, tranche, secretHex);
  const uri = `${DOORSTEP_QR_PREFIX}txid=${txid}&tranche=${tranche}&secret=${secretHex}&cs=${checksum}`;
  if (uri.length > MAX_DOORSTEP_QR_URI_LEN) throw new Error("doorstep QR URI exceeds MAX_DOORSTEP_QR_URI_LEN");
  return { uri, payload: uri, txid, tranche, deliveryPoint, checksum };
}

export function verifyDoorstepClaim(qrUri, expectedTxid, expectedTranche, expectedDeliveryPoint) {
  try {
    if (
      typeof qrUri !== "string" ||
      qrUri.length === 0 ||
      qrUri.length > MAX_DOORSTEP_QR_URI_LEN ||
      !/^[\x21-\x7e]+$/.test(qrUri) ||
      !qrUri.startsWith(DOORSTEP_QR_PREFIX)
    ) {
      return false;
    }
    if (typeof expectedTxid !== "string" || !/^[0-9a-f]{64}$/.test(expectedTxid)) return false;
    if (!Number.isSafeInteger(expectedTranche) || expectedTranche < 0 || expectedTranche > 0xffffffff) return false;
    validatePubkeyHex(expectedDeliveryPoint);

    const query = qrUri.slice(DOORSTEP_QR_PREFIX.length);
    const parts = query.split("&");
    const expectedKeys = ["txid", "tranche", "secret", "cs"];
    if (parts.length !== expectedKeys.length) return false;

    const vals = Object.create(null);
    for (let i = 0; i < expectedKeys.length; i++) {
      const eq = parts[i].indexOf("=");
      if (eq <= 0) return false;
      const k = parts[i].slice(0, eq);
      const v = parts[i].slice(eq + 1);
      if (k !== expectedKeys[i] || !v || v.includes("=")) return false;
      vals[k] = v;
    }

    if (!/^[0-9a-f]{64}$/.test(vals.txid)) return false;
    if (!isCanonicalDecimalStr(vals.tranche)) return false;
    const trancheNum = BigInt(vals.tranche);
    if (trancheNum < 0n || trancheNum > 0xffffffffn) return false;
    const tranche = Number(trancheNum);
    if (!/^[0-9a-f]{64}$/.test(vals.secret)) return false;
    if (!/^[0-9a-f]{64}$/.test(vals.cs)) return false;

    if (!ctEqBytes(hexToBytes(vals.txid), hexToBytes(expectedTxid))) return false;
    if (tranche !== expectedTranche) return false;

    const expectedCs = doorstepQrChecksum(vals.txid, tranche, vals.secret);
    if (!ctEqBytes(hexToBytes(vals.cs), hexToBytes(expectedCs))) return false;

    const derivedPoint = scalarMulG(vals.secret);
    return ctEqBytes(hexToBytes(derivedPoint), hexToBytes(expectedDeliveryPoint));
  } catch {
    return false;
  }
}

// ---- ISO/IEC 18004 QR (Byte, Level M, V1..V22) adapted from freebay/app.js ----
const EC_M = [10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28];
const NB_M = [1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17];
const rawCw = (v) => { let r = (16 * v + 128) * v + 64; if (v >= 2) { const na = Math.floor(v / 7) + 2; r -= (25 * na - 10) * na - 55; if (v >= 7) r -= 36; } return Math.floor(r / 8); };
const alignPos = (v) => { if (v === 1) return []; const num = Math.floor(v / 7) + 2; const step = v === 32 ? 26 : Math.floor((v * 4 + num * 2 + 1) / (num * 2 - 2)) * 2; const size = 17 + 4 * v; const res = new Array(num); res[0] = 6; let pos = size - 7; for (let i = num - 1; i >= 1; i--) { res[i] = pos; pos -= step; } return res; };
const specM = (v) => { const ec = EC_M[v - 1], nb = NB_M[v - 1], raw = rawCw(v), dataCw = raw - ec * nb, shortTot = Math.floor(raw / nb), nShort = nb - (raw % nb), nLong = nb - nShort; return { version: v, size: 17 + 4 * v, dataCw, ecPerBlock: ec, blocks: [nShort, shortTot - ec, nLong, nLong === 0 ? 0 : shortTot + 1 - ec], align: alignPos(v) }; };
const capM = (s) => Math.floor((s.dataCw * 8 - 4 - (s.version <= 9 ? 8 : 16)) / 8);
const gfMul = (a, b) => { let r = 0, x = a & 255, y = b & 255; for (let i = 0; i < 8; i++) { if (y & 1) r ^= x; const hi = x & 128; x = (x << 1) & 255; if (hi) x ^= 0x1d; y >>= 1; } return r; };
const rsGen = (deg) => { let poly = [1], root = 1; for (let d = 0; d < deg; d++) { const nx = new Array(poly.length + 1).fill(0); for (let i = 0; i < poly.length; i++) { nx[i] ^= poly[i]; nx[i + 1] ^= gfMul(poly[i], root); } poly = nx; root = gfMul(root, 2); } return poly; };
const rsEc = (data, ecLen) => { const gen = rsGen(ecLen); const rem = new Array(ecLen).fill(0); for (const byte of data) { const f = byte ^ rem[0]; rem.shift(); rem.push(0); for (let i = 0; i < ecLen; i++) rem[i] ^= gfMul(gen[i + 1], f); } return rem; };
const fmtBits = (mask) => { const data = mask & 7; let rem = data << 10; for (let i = 4; i >= 0; i--) if (rem & (1 << (i + 10))) rem ^= 0x537 << i; return ((data << 10) | rem) ^ 0x5412; };
const verBits = (v) => { let rem = v << 12; for (let i = 5; i >= 0; i--) if (rem & (1 << (i + 12))) rem ^= 0x1f25 << i; return (v << 12) | rem; };
function penalty(g, n) { let pen = 0; for (let y = 0; y < n; y++) { let run = 1; for (let x = 1; x < n; x++) { if (g[y * n + x] === g[y * n + x - 1]) run++; else { if (run >= 5) pen += 3 + run - 5; run = 1; } } if (run >= 5) pen += 3 + run - 5; } for (let x = 0; x < n; x++) { let run = 1; for (let y = 1; y < n; y++) { if (g[y * n + x] === g[(y - 1) * n + x]) run++; else { if (run >= 5) pen += 3 + run - 5; run = 1; } } if (run >= 5) pen += 3 + run - 5; } for (let y = 0; y < n - 1; y++) for (let x = 0; x < n - 1; x++) { const c = g[y * n + x]; if (c === g[y * n + x + 1] && c === g[(y + 1) * n + x] && c === g[(y + 1) * n + x + 1]) pen += 3; } let dark = 0; for (const c of g) if (c) dark++; pen += Math.floor(Math.abs(Math.floor(dark * 100 / (n * n)) - 50) / 5) * 10; return pen; }

export function encodeQrByteM(payload) {
  const bytes = payload instanceof Uint8Array ? payload : utf8ToBytes(payload);
  let spec = null;
  for (let v = 1; v <= 22; v++) { const c = specM(v); if (bytes.length <= capM(c)) { spec = c; break; } }
  if (!spec) throw new Error("payload exceeds QR V22-M capacity");
  const bits = []; const push = (val, len) => { for (let i = len - 1; i >= 0; i--) bits.push(((val >>> i) & 1) !== 0); };
  push(4, 4); push(bytes.length, spec.version <= 9 ? 8 : 16); for (const b of bytes) push(b, 8);
  const maxBits = spec.dataCw * 8; push(0, Math.min(4, maxBits - bits.length)); while (bits.length % 8) bits.push(false);
  const dataBytes = []; for (let o = 0; o < bits.length; o += 8) { let val = 0; for (let b = 0; b < 8; b++) val = (val << 1) | (bits[o + b] ? 1 : 0); dataBytes.push(val); }
  const pads = [0xec, 0x11]; let pi = 0; while (dataBytes.length < spec.dataCw) dataBytes.push(pads[pi++ % 2]);
  const [g1n, g1len, g2n, g2len] = spec.blocks; const dataBlocks = [], ecBlocks = []; let cur = 0;
  for (let i = 0; i < g1n; i++) { const blk = dataBytes.slice(cur, cur + g1len); cur += g1len; ecBlocks.push(rsEc(blk, spec.ecPerBlock)); dataBlocks.push(blk); }
  for (let i = 0; i < g2n; i++) { const blk = dataBytes.slice(cur, cur + g2len); cur += g2len; ecBlocks.push(rsEc(blk, spec.ecPerBlock)); dataBlocks.push(blk); }
  const codewords = []; const maxD = Math.max(g1len, g2len);
  for (let i = 0; i < maxD; i++) for (const blk of dataBlocks) if (i < blk.length) codewords.push(blk[i]);
  for (let i = 0; i < spec.ecPerBlock; i++) for (const blk of ecBlocks) codewords.push(blk[i]);
  const n = spec.size, base = new Array(n * n).fill(false), isFn = new Array(n * n).fill(false);
  const setFn = (x, y, d) => { base[y * n + x] = d; isFn[y * n + x] = true; };
  for (const [fx, fy] of [[0, 0], [n - 7, 0], [0, n - 7]]) for (let dy = -1; dy <= 7; dy++) for (let dx = -1; dx <= 7; dx++) { const x = fx + dx, y = fy + dy; if (x < 0 || y < 0 || x >= n || y >= n) continue; const dist = Math.max(Math.abs(dx - 3), Math.abs(dy - 3)); setFn(x, y, dist !== 2 && dist !== 4); }
  for (let i = 8; i < n - 8; i++) { setFn(i, 6, i % 2 === 0); setFn(6, i, i % 2 === 0); }
  for (const ay of spec.align) for (const ax of spec.align) { if ((ax <= 8 && ay <= 8) || (ax >= n - 9 && ay <= 8) || (ax <= 8 && ay >= n - 9)) continue; for (let dy = -2; dy <= 2; dy++) for (let dx = -2; dx <= 2; dx++) setFn(ax + dx, ay + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1); }
  for (let i = 0; i < 9; i++) if (i !== 6) { setFn(8, i, false); setFn(i, 8, false); }
  for (let i = 0; i < 8; i++) { setFn(n - 1 - i, 8, false); setFn(8, n - 1 - i, false); }
  setFn(8, n - 8, true);
  if (spec.version >= 7) { const vb = verBits(spec.version); for (let i = 0; i < 18; i++) { const d = ((vb >>> i) & 1) !== 0; setFn(n - 11 + (i % 3), Math.floor(i / 3), d); setFn(Math.floor(i / 3), n - 11 + (i % 3), d); } }
  const rawBits = []; for (const cw of codewords) for (let b = 7; b >= 0; b--) rawBits.push(((cw >>> b) & 1) !== 0);
  let bitIdx = 0, upward = true, col = n - 1;
  while (col > 0) { if (col === 6) col--; for (let step = 0; step < n; step++) { const row = upward ? n - 1 - step : step; for (let dc = 0; dc < 2; dc++) { const cx = col - dc; if (!isFn[row * n + cx]) { base[row * n + cx] = bitIdx < rawBits.length ? rawBits[bitIdx] : false; bitIdx++; } } } upward = !upward; col -= 2; }
  let bestMask = 0, bestPen = Infinity, bestGrid = base;
  for (let mask = 0; mask < 8; mask++) {
    const g = base.slice();
    for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) if (!isFn[y * n + x]) { let inv = false; if (mask === 0) inv = (x + y) % 2 === 0; else if (mask === 1) inv = y % 2 === 0; else if (mask === 2) inv = x % 3 === 0; else if (mask === 3) inv = (x + y) % 3 === 0; else if (mask === 4) inv = (Math.floor(y / 2) + Math.floor(x / 3)) % 2 === 0; else if (mask === 5) inv = (x * y) % 2 + (x * y) % 3 === 0; else if (mask === 6) inv = ((x * y) % 2 + (x * y) % 3) % 2 === 0; else inv = ((x + y) % 2 + (x * y) % 3) % 2 === 0; if (inv) g[y * n + x] = !g[y * n + x]; }
    const fb = fmtBits(mask);
    for (let i = 0; i < 6; i++) g[i * n + 8] = ((fb >>> i) & 1) !== 0; g[7 * n + 8] = ((fb >>> 6) & 1) !== 0; g[8 * n + 8] = ((fb >>> 7) & 1) !== 0; g[8 * n + 7] = ((fb >>> 8) & 1) !== 0;
    for (let i = 9; i < 15; i++) g[8 * n + (14 - i)] = ((fb >>> i) & 1) !== 0;
    for (let i = 0; i < 8; i++) g[8 * n + (n - 1 - i)] = ((fb >>> i) & 1) !== 0;
    for (let i = 8; i < 15; i++) g[(n - 15 + i) * n + 8] = ((fb >>> i) & 1) !== 0;
    const pen = penalty(g, n); if (pen < bestPen) { bestPen = pen; bestMask = mask; bestGrid = g; }
  }
  const modules = []; for (let y = 0; y < n; y++) modules.push(bestGrid.slice(y * n, (y + 1) * n));
  return { version: spec.version, size: n, mask: bestMask, quietZone: 4, modules };
}

export function qrSvgString(payload, modulePx = 4) {
  const qr = encodeQrByteM(payload);
  const m = Math.max(1, Number(modulePx) || 4);
  const q = qr.quietZone;
  const dim = (qr.size + 2 * q) * m;
  // String is a data value for tests/callers; browser app builds QR via DOM nodes, never via this string.
  const parts = [`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${dim} ${dim}" width="${dim}" height="${dim}" shape-rendering="crispEdges">`, `<rect width="100%" height="100%" fill="#ffffff"/>`];
  for (let y = 0; y < qr.size; y++) for (let x = 0; x < qr.size; x++) if (qr.modules[y][x]) parts.push(`<rect x="${(x + q) * m}" y="${(y + q) * m}" width="${m}" height="${m}" fill="#000000"/>`);
  parts.push("</svg>");
  return parts.join("");
}
