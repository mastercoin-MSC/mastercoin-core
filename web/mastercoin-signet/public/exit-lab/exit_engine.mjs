// Zero-dependency Signet/Regtest BTC Vault & Quorum-Death Exit Lab Engine (#1216).
// Mirrors `rust/crates/mastercoin-shielded/src/signet_vault_drill.rs` bit-for-bit.
//
// NOTE: This browser/Node engine is a Signet-only educational & verification lab.
// Mainnet addresses (bc1..., 1..., 3...) and mainnet network mode are strictly refused.
// For real signing on Signet/Regtest, prefer the Rust `mastercoin-shielded-exit` CLI.

export const SIGNET_REHEARSAL_CLTV_DELAY = 6;
export const MAX_REHEARSAL_CLTV_DELAY = 26_208;
export const CLTV_LOCKTIME_THRESHOLD = 500_000_000;
export const DRILL_CLTV_MIN_HEIGHT = 17;
export const DENOMINATIONS_SATS = [10_000, 100_000, 1_000_000, 10_000_000];
export const EXIT_TX_MAX_VSIZE_VB = 267;
export const CPFP_ANCHOR_SATS = 1_000;
export const MIN_PAYOUT_SATS = 5_460;
export const EXIT_SEQUENCE = 0xfffffffd;
export const ALLOWED_REHEARSAL_NETWORKS = Object.freeze(["signet", "testnet", "regtest"]);

export function normalizeRehearsalNetwork(network) {
  if (typeof network !== "string") {
    throw new Error(
      `Unsupported network: expected one of ${ALLOWED_REHEARSAL_NETWORKS.join(", ")} (mainnet is strictly forbidden).`,
    );
  }
  const normalized = network.trim().toLowerCase();
  if (normalized === "mainnet" || normalized === "main" || normalized === "bitcoin") {
    throw new Error("Mainnet is strictly forbidden in this Signet rehearsal lab.");
  }
  if (!ALLOWED_REHEARSAL_NETWORKS.includes(normalized)) {
    throw new Error(
      `Unsupported network '${network}': only ${ALLOWED_REHEARSAL_NETWORKS.join(", ")} are permitted.`,
    );
  }
  return normalized;
}

const DOMAIN_HOLDER_SECRET = "Mastercoin:ForceExit:SeedRecovery:HolderSecret:v1";
const DOMAIN_EXIT_PREIMAGE = "Mastercoin:ForceExit:SeedRecovery:ExitPreimage:v1";
const DOMAIN_NOTE_COMMITMENT = "Mastercoin:ForceExit:SeedRecovery:NoteCommitment:v1";

const TEXT_ENCODER = new TextEncoder();

export function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hexStr) {
  const s = String(hexStr || "").trim().toLowerCase();
  if (s.length % 2 !== 0 || !/^[0-9a-f]*$/.test(s)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function concatBytes(...arrays) {
  let len = 0;
  for (const a of arrays) len += a.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const a of arrays) {
    out.set(a, off);
    off += a.length;
  }
  return out;
}

export function equalBytes(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

// --- Synchronous pure-JS SHA-256 (FIPS 180-4) ---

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

function rotr(x, n) {
  return (x >>> n) | (x << (32 - n));
}

export function sha256(input) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  const bitLen = BigInt(bytes.length) * 8n;
  const padLen = (64 - ((bytes.length + 9) % 64)) % 64;
  const padded = new Uint8Array(bytes.length + 1 + padLen + 8);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  const dv = new DataView(padded.buffer);
  dv.setUint32(padded.length - 8, Number((bitLen >> 32n) & 0xffffffffn), false);
  dv.setUint32(padded.length - 4, Number(bitLen & 0xffffffffn), false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  for (let off = 0; off < padded.length; off += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = dv.getUint32(off + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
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
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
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

// --- Pure-JS BigInt secp256k1 generator multiplication ---

const SECP_P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const SECP_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const SECP_GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
const SECP_GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;

function modP(a) {
  const r = a % SECP_P;
  return r >= 0n ? r : r + SECP_P;
}

function modInvP(a) {
  let t = 0n;
  let newT = 1n;
  let r = SECP_P;
  let newR = modP(a);
  while (newR !== 0n) {
    const q = r / newR;
    [t, newT] = [newT, t - q * newT];
    [r, newR] = [newR, r - q * newR];
  }
  if (r !== 1n) throw new Error("Non-invertible field element");
  return t < 0n ? t + SECP_P : t;
}

function pointDouble(p) {
  if (!p) return null;
  const [x1, y1, z1] = p;
  if (y1 === 0n || z1 === 0n) return null;
  const y1Sq = modP(y1 * y1);
  const s = modP(4n * x1 * y1Sq);
  const m = modP(3n * x1 * x1);
  const x3 = modP(m * m - 2n * s);
  const y3 = modP(m * (s - x3) - 8n * y1Sq * y1Sq);
  const z3 = modP(2n * y1 * z1);
  return [x3, y3, z3];
}

function pointAdd(p1, p2) {
  if (!p1) return p2;
  if (!p2) return p1;
  const [x1, y1, z1] = p1;
  const [x2, y2, z2] = p2;
  const z1Sq = modP(z1 * z1);
  const z2Sq = modP(z2 * z2);
  const u1 = modP(x1 * z2Sq);
  const u2 = modP(x2 * z1Sq);
  const s1 = modP(y1 * z2Sq * z2);
  const s2 = modP(y2 * z1Sq * z1);
  if (u1 === u2) {
    if (s1 !== s2) return null;
    return pointDouble(p1);
  }
  const h = modP(u2 - u1);
  const hSq = modP(h * h);
  const hCu = modP(h * hSq);
  const r = modP(s2 - s1);
  const x3 = modP(r * r - hCu - 2n * u1 * hSq);
  const y3 = modP(r * (u1 * hSq - x3) - s1 * hCu);
  const z3 = modP(h * z1 * z2);
  return [x3, y3, z3];
}

function bytesToBigInt(bytes) {
  let n = 0n;
  for (let i = 0; i < bytes.length; i++) {
    n = (n << 8n) | BigInt(bytes[i]);
  }
  return n;
}

function bigIntTo32Bytes(n) {
  const out = new Uint8Array(32);
  let cur = n;
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(cur & 0xffn);
    cur >>= 8n;
  }
  return out;
}

export function secp256k1MulG(scalarBytes) {
  if (scalarBytes.length !== 32) throw new Error("Scalar must be 32 bytes");
  let k = bytesToBigInt(scalarBytes) % SECP_N;
  if (k === 0n) throw new Error("Scalar must be non-zero mod n");
  let res = null;
  let addend = [SECP_GX, SECP_GY, 1n];
  for (let i = 0; i < 256; i++) {
    if (k & 1n) res = pointAdd(res, addend);
    addend = pointDouble(addend);
    k >>= 1n;
    if (k === 0n) break;
  }
  if (!res) throw new Error("Point at infinity");
  const zInv = modInvP(res[2]);
  const zInv2 = modP(zInv * zInv);
  const x = modP(res[0] * zInv2);
  const y = modP(res[1] * zInv2 * zInv);
  const out = new Uint8Array(33);
  out[0] = (y & 1n) === 0n ? 0x02 : 0x03;
  out.set(bigIntTo32Bytes(x), 1);
  return out;
}

export function isValidCompressedPubkey(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length !== 33) return false;
  if (bytes[0] !== 0x02 && bytes[0] !== 0x03) return false;
  const x = bytesToBigInt(bytes.slice(1));
  if (x === 0n || x >= SECP_P) return false;
  const rhs = modP(x * x * x + 7n);
  // Euler criterion for secp256k1 (p % 4 == 3)
  let base = rhs;
  let exp = (SECP_P - 1n) >> 1n;
  let r = 1n;
  while (exp > 0n) {
    if (exp & 1n) r = modP(r * base);
    base = modP(base * base);
    exp >>= 1n;
  }
  return r === 1n;
}

// --- Deterministic derivation matching signet_vault_drill.rs ---

function u32Be(n) {
  if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) {
    throw new Error("Invalid uint32 value");
  }
  return new Uint8Array([(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]);
}

function domainHashIndex(domain, seedBytes, index) {
  if (seedBytes.length !== 32) throw new Error("Seed must be exactly 32 bytes (64 hex chars)");
  return sha256(concatBytes(TEXT_ENCODER.encode(domain), seedBytes, u32Be(index)));
}

function scalarFromDomain(domain, seedBytes, index) {
  const digest = domainHashIndex(domain, seedBytes, index);
  let s = bytesToBigInt(digest) % SECP_N;
  if (s === 0n) s = 1n;
  return bigIntTo32Bytes(s);
}

export function deriveDrillHolderSecret(seedBytes, index) {
  return scalarFromDomain(DOMAIN_HOLDER_SECRET, seedBytes, index);
}

export function deriveDrillHolderPubkey(seedBytes, index) {
  return secp256k1MulG(deriveDrillHolderSecret(seedBytes, index));
}

export function deriveDrillExitPreimage(seedBytes, index) {
  return domainHashIndex(DOMAIN_EXIT_PREIMAGE, seedBytes, index);
}

export function deriveDrillExitPreimageHash(seedBytes, index) {
  return sha256(deriveDrillExitPreimage(seedBytes, index));
}

export function deriveDrillNoteCommitment(seedBytes, index) {
  return secp256k1MulG(scalarFromDomain(DOMAIN_NOTE_COMMITMENT, seedBytes, index));
}

// --- BIP-173 Bech32 / BIP-350 Bech32m ---

const BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_CONST = 1;
const BECH32M_CONST = 0x2bc830a3;
const BECH32_GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

function bech32Polymod(values) {
  let chk = 1;
  for (let i = 0; i < values.length; i++) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ values[i];
    for (let j = 0; j < 5; j++) {
      if ((top >>> j) & 1) chk ^= BECH32_GEN[j];
    }
  }
  return chk >>> 0;
}

function bech32HrpExpand(hrp) {
  const out = [];
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) >>> 5);
  out.push(0);
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) & 31);
  return out;
}

function convertBits(data, fromBits, toBits, pad) {
  let acc = 0;
  let bits = 0;
  const out = [];
  const maxv = (1 << toBits) - 1;
  for (let i = 0; i < data.length; i++) {
    const value = data[i];
    if (value < 0 || (value >>> fromBits) !== 0) {
      throw new Error("Invalid bit conversion input");
    }
    acc = (acc << fromBits) | value;
    bits += fromBits;
    while (bits >= toBits) {
      bits -= toBits;
      out.push((acc >>> bits) & maxv);
    }
  }
  if (pad) {
    if (bits > 0) out.push((acc << (toBits - bits)) & maxv);
  } else if (bits >= fromBits || ((acc << (toBits - bits)) & maxv) !== 0) {
    throw new Error("Invalid bech32 padding");
  }
  return out;
}

export function encodeP2wshAddress(wshBytes, hrp = "tb") {
  if (hrp !== "tb" && hrp !== "bcrt") {
    throw new Error("Only Signet/Testnet ('tb') and Regtest ('bcrt') are permitted");
  }
  if (!(wshBytes instanceof Uint8Array) || wshBytes.length !== 32) {
    throw new Error("P2WSH witness program must be 32 bytes");
  }
  const words = [0, ...convertBits(wshBytes, 8, 5, true)];
  const values = [...bech32HrpExpand(hrp), ...words, 0, 0, 0, 0, 0, 0];
  const mod = bech32Polymod(values) ^ BECH32_CONST;
  const checksum = [];
  for (let i = 0; i < 6; i++) checksum.push((mod >>> (5 * (5 - i))) & 31);
  return `${hrp}1${[...words, ...checksum].map((v) => BECH32_CHARSET[v]).join("")}`;
}

export function validateDestinationAddress(rawAddress, network = "signet") {
  let normalizedNetwork;
  try {
    normalizedNetwork = normalizeRehearsalNetwork(network);
  } catch (err) {
    return { valid: false, reason: err.message };
  }
  const addr = String(rawAddress || "").trim();
  if (!addr) return { valid: false, reason: "Enter a destination Signet Bitcoin address." };
  const lower = addr.toLowerCase();
  if (lower.startsWith("bc1") || /^[13]/.test(addr)) {
    return {
      valid: false,
      reason: "Mainnet address refused in Signet mode. Use a tb1q... or tb1p... address.",
    };
  }
  if (addr !== lower && addr !== addr.toUpperCase()) {
    return { valid: false, reason: "Mixed-case Bech32/Bech32m address is invalid." };
  }
  const expectedHrp = normalizedNetwork === "regtest" ? "bcrt" : "tb";
  const sep = lower.lastIndexOf("1");
  if (sep < 1 || sep + 7 > lower.length) {
    return { valid: false, reason: "Address must be a valid Bech32/Bech32m address." };
  }
  const hrp = lower.slice(0, sep);
  if (hrp !== expectedHrp) {
    return { valid: false, reason: `Expected HRP '${expectedHrp}' for ${normalizedNetwork}, got '${hrp}'.` };
  }
  const data = [];
  for (let i = sep + 1; i < lower.length; i++) {
    const idx = BECH32_CHARSET.indexOf(lower[i]);
    if (idx === -1) return { valid: false, reason: "Invalid Bech32 character in address." };
    data.push(idx);
  }
  const poly = bech32Polymod([...bech32HrpExpand(hrp), ...data]);
  if (poly !== BECH32_CONST && poly !== BECH32M_CONST) {
    return { valid: false, reason: "Invalid Bech32/Bech32m checksum." };
  }
  const witver = data[0];
  let program;
  try {
    program = convertBits(data.slice(1, -6), 5, 8, false);
  } catch (err) {
    return { valid: false, reason: err.message };
  }
  if (witver === 0 && poly === BECH32_CONST && program.length === 20) {
    return { valid: true, address: lower, kind: "P2WPKH", hrp, programLen: 20 };
  }
  if (witver === 0 && poly === BECH32_CONST && program.length === 32) {
    return { valid: true, address: lower, kind: "P2WSH", hrp, programLen: 32 };
  }
  if (witver === 1 && poly === BECH32M_CONST && program.length === 32) {
    return { valid: true, address: lower, kind: "P2TR (Taproot)", hrp, programLen: 32 };
  }
  return { valid: false, reason: "Unsupported witness version or program length." };
}

// --- Canonical P2WSH witnessScript builder & Ruling-5 auditor ---

export function pushScriptNum(n) {
  if (!Number.isInteger(n) || n < 0 || n >= CLTV_LOCKTIME_THRESHOLD) {
    throw new Error("CLTV height out of block-height range");
  }
  const bytes = [];
  let x = n;
  while (true) {
    bytes.push(x & 0xff);
    x >>>= 8;
    if (x === 0) break;
  }
  if ((bytes[bytes.length - 1] & 0x80) !== 0) bytes.push(0);
  return new Uint8Array([bytes.length, ...bytes]);
}

function pushBytes(data) {
  if (data.length >= 0x4c) throw new Error("Data push exceeds direct push opcode");
  return new Uint8Array([data.length, ...data]);
}

export function buildCanonicalVaultScript({
  holderPubkey,
  operatorPubkeys,
  cltvHeight,
  exitPreimageHash,
}) {
  if (!isValidCompressedPubkey(holderPubkey)) {
    throw new Error("Invalid compressed holder pubkey");
  }
  if (!Array.isArray(operatorPubkeys) || operatorPubkeys.length !== 3) {
    throw new Error("Exactly 3 operator pubkeys required");
  }
  for (let i = 0; i < 3; i++) {
    if (!isValidCompressedPubkey(operatorPubkeys[i])) {
      throw new Error(`Invalid compressed operator[${i}] pubkey`);
    }
    if (equalBytes(operatorPubkeys[i], holderPubkey)) {
      throw new Error("Holder pubkey must not duplicate an operator pubkey");
    }
    for (let j = i + 1; j < 3; j++) {
      if (equalBytes(operatorPubkeys[i], operatorPubkeys[j])) {
        throw new Error("Operator pubkeys must be distinct");
      }
    }
  }
  if (!Number.isInteger(cltvHeight) || cltvHeight < DRILL_CLTV_MIN_HEIGHT || cltvHeight >= CLTV_LOCKTIME_THRESHOLD) {
    throw new Error("CLTV height must be in block-height mode [17, 500_000_000)");
  }
  if (!(exitPreimageHash instanceof Uint8Array) || exitPreimageHash.length !== 32) {
    throw new Error("exitPreimageHash must be 32 bytes");
  }
  if (exitPreimageHash.every((b) => b === 0)) {
    throw new Error("exitPreimageHash must be non-zero");
  }

  return concatBytes(
    new Uint8Array([0x63]), // OP_IF
    pushBytes(holderPubkey),
    new Uint8Array([0xad, 0x52]), // OP_CHECKSIGVERIFY OP_2
    pushBytes(operatorPubkeys[0]),
    pushBytes(operatorPubkeys[1]),
    pushBytes(operatorPubkeys[2]),
    new Uint8Array([0x53, 0xae, 0x67]), // OP_3 OP_CHECKMULTISIG OP_ELSE
    pushScriptNum(cltvHeight),
    new Uint8Array([0xb1, 0x75, 0xa8]), // OP_CHECKLOCKTIMEVERIFY OP_DROP OP_SHA256
    pushBytes(exitPreimageHash),
    new Uint8Array([0x88]), // OP_EQUALVERIFY
    pushBytes(holderPubkey),
    new Uint8Array([0xac, 0x68]), // OP_CHECKSIG OP_ENDIF
  );
}

function readScriptNum(bytes) {
  if (bytes.length === 0 || bytes.length > 5) return null;
  if (bytes.length > 1 && bytes[bytes.length - 1] === 0 && (bytes[bytes.length - 2] & 0x80) === 0) {
    return null; // non-minimal
  }
  if ((bytes[bytes.length - 1] & 0x80) !== 0) return null; // negative
  let n = 0;
  for (let i = 0; i < bytes.length; i++) n += bytes[i] * Math.pow(256, i);
  return n;
}

export function auditVaultScript(wsBytes) {
  const checks = [];
  const fail = (name, detail) => ({
    passed: false,
    checks: [...checks, { name, ok: false, detail }],
  });

  if (!(wsBytes instanceof Uint8Array) || wsBytes.length === 0) {
    return fail("Non-empty witnessScript", "Empty or invalid byte array");
  }
  let pos = 0;
  const need = (n) => pos + n <= wsBytes.length;
  const readOp = () => wsBytes[pos++];
  const readPush = (expectedLen) => {
    if (!need(1)) return null;
    const len = wsBytes[pos++];
    if (len >= 0x4c || !need(len)) return null;
    if (expectedLen !== undefined && len !== expectedLen) return null;
    const slice = wsBytes.slice(pos, pos + len);
    pos += len;
    return slice;
  };

  if (!need(1) || readOp() !== 0x63) return fail("Opens with OP_IF", "Expected opcode 0x63");
  checks.push({ name: "Two-branch OP_IF envelope", ok: true, detail: "OP_IF (0x63)" });

  const holderIf = readPush(33);
  if (!holderIf || !isValidCompressedPubkey(holderIf)) {
    return fail("Cooperative holder key", "Missing or invalid 33-byte pubkey");
  }
  if (!need(1) || readOp() !== 0xad) {
    return fail("Holder signature required on OP_IF", "Expected OP_CHECKSIGVERIFY (0xad)");
  }
  checks.push({
    name: "Holder mandatory on cooperative path",
    ok: true,
    detail: `${bytesToHex(holderIf).slice(0, 12)}... OP_CHECKSIGVERIFY`,
  });

  if (!need(1) || readOp() !== 0x52) return fail("2-of-3 quorum OP_2", "Expected OP_2 (0x52)");
  const ops = [];
  for (let i = 0; i < 3; i++) {
    const opPk = readPush(33);
    if (!opPk || !isValidCompressedPubkey(opPk)) {
      return fail(`Operator key ${i + 1}`, "Invalid 33-byte compressed pubkey");
    }
    if (equalBytes(opPk, holderIf)) {
      return fail("Holder distinct from quorum", `Operator ${i + 1} matches holder key`);
    }
    for (const prev of ops) {
      if (equalBytes(prev, opPk)) return fail("Distinct quorum keys", "Duplicate operator pubkey");
    }
    ops.push(opPk);
  }
  if (!need(2) || readOp() !== 0x53 || readOp() !== 0xae) {
    return fail("2-of-3 OP_CHECKMULTISIG", "Expected OP_3 (0x53) OP_CHECKMULTISIG (0xae)");
  }
  checks.push({ name: "2-of-3 distinct operator multisig", ok: true, detail: "OP_2 <3 keys> OP_3 OP_CHECKMULTISIG" });

  if (!need(1) || readOp() !== 0x67) return fail("OP_ELSE branch", "Expected OP_ELSE (0x67)");
  const cltvBytes = readPush();
  const cltvHeight = cltvBytes ? readScriptNum(cltvBytes) : null;
  if (cltvHeight === null || cltvHeight < DRILL_CLTV_MIN_HEIGHT || cltvHeight >= CLTV_LOCKTIME_THRESHOLD) {
    return fail("BIP-65 block-height CLTV", "Invalid or non-minimal CLTV height push");
  }
  if (!need(3) || readOp() !== 0xb1 || readOp() !== 0x75 || readOp() !== 0xa8) {
    return fail("CLTV + SHA256 opcodes", "Expected CLTV DROP SHA256 (0xb1 0x75 0xa8)");
  }
  const preimageHash = readPush(32);
  if (!preimageHash || preimageHash.every((b) => b === 0)) {
    return fail("Exit preimage hashlock", "Missing or all-zero 32-byte SHA-256 hash");
  }
  if (!need(1) || readOp() !== 0x88) {
    return fail("Preimage OP_EQUALVERIFY", "Expected OP_EQUALVERIFY (0x88)");
  }
  checks.push({
    name: "Unilateral CLTV + SHA256 hashlock",
    ok: true,
    detail: `height ${cltvHeight.toLocaleString()} + SHA256 hashlock`,
  });

  const holderElse = readPush(33);
  if (!holderElse || !equalBytes(holderElse, holderIf)) {
    return fail("Ruling 5: same holder key on OP_ELSE", "OP_ELSE pubkey does not match OP_IF holder key");
  }
  if (!need(2) || readOp() !== 0xac || readOp() !== 0x68 || pos !== wsBytes.length) {
    return fail("Clean OP_CHECKSIG OP_ENDIF termination", "Unexpected opcodes or trailing bytes");
  }
  checks.push({
    name: "Ruling 5: zero operator-only sweep path",
    ok: true,
    detail: "Holder key mandatory on both OP_IF and OP_ELSE; script ends cleanly at OP_ENDIF",
  });

  return {
    passed: true,
    checks,
    holderPubkeyHex: bytesToHex(holderIf),
    operatorPubkeysHex: ops.map(bytesToHex),
    cltvHeight,
    exitPreimageHashHex: bytesToHex(preimageHash),
    scriptLen: wsBytes.length,
    wshHex: bytesToHex(sha256(wsBytes)),
  };
}

// --- Vault builder, unilateral exit & BIP-125 RBF calculator ---

export function buildRehearsalVault({
  network = "signet",
  seedHex,
  index = 0,
  operatorPubkeysHex,
  denominationSats = 10_000,
  fundingHeight = 337_812,
  cltvDelayBlocks = SIGNET_REHEARSAL_CLTV_DELAY,
}) {
  const normalizedNetwork = normalizeRehearsalNetwork(network);
  if (!DENOMINATIONS_SATS.includes(denominationSats)) {
    throw new Error(`Denomination must be one of ${DENOMINATIONS_SATS.join(", ")} sats`);
  }
  if (!Number.isInteger(cltvDelayBlocks) || cltvDelayBlocks < 1 || cltvDelayBlocks > MAX_REHEARSAL_CLTV_DELAY) {
    throw new Error(`CLTV delay must be in 1..=${MAX_REHEARSAL_CLTV_DELAY}`);
  }
  const seedBytes = hexToBytes(seedHex);
  if (seedBytes.length !== 32) throw new Error("Seed must be 32 bytes (64 hex chars)");
  const holderPubkey = deriveDrillHolderPubkey(seedBytes, index);
  const exitPreimageHash = deriveDrillExitPreimageHash(seedBytes, index);
  const operatorPubkeys = operatorPubkeysHex.map(hexToBytes);
  const cltvHeight = fundingHeight + cltvDelayBlocks;
  const witnessScript = buildCanonicalVaultScript({
    holderPubkey,
    operatorPubkeys,
    cltvHeight,
    exitPreimageHash,
  });
  const wsh = sha256(witnessScript);
  const hrp = normalizedNetwork === "regtest" ? "bcrt" : "tb";
  const p2wshAddress = encodeP2wshAddress(wsh, hrp);
  const audit = auditVaultScript(witnessScript);
  return {
    network: normalizedNetwork,
    index,
    denominationSats,
    fundingHeight,
    cltvDelayBlocks,
    cltvHeight,
    holderPubkeyHex: bytesToHex(holderPubkey),
    exitPreimageHashHex: bytesToHex(exitPreimageHash),
    witnessScriptBytes: witnessScript,
    witnessScriptHex: bytesToHex(witnessScript),
    scriptPubkeyHex: `0020${bytesToHex(wsh)}`,
    wshHex: bytesToHex(wsh),
    p2wshAddress,
    audit,
  };
}

export function planUnilateralExit({
  denominationSats,
  feeRateSatPerVb,
  destinationAddress,
  network = "signet",
  cltvHeight,
}) {
  if (!DENOMINATIONS_SATS.includes(denominationSats)) {
    throw new Error("Invalid fixed denomination");
  }
  const destCheck = validateDestinationAddress(destinationAddress, network);
  if (!destCheck.valid) throw new Error(destCheck.reason);
  if (!Number.isInteger(feeRateSatPerVb) || feeRateSatPerVb <= 0) {
    throw new Error("Fee rate must be a positive integer sat/vB");
  }
  const feeSats = EXIT_TX_MAX_VSIZE_VB * feeRateSatPerVb;
  const payoutSats = denominationSats - feeSats - CPFP_ANCHOR_SATS;
  if (payoutSats < MIN_PAYOUT_SATS) {
    throw new Error(
      `Fee leaves payout (${Math.max(0, payoutSats)} sats) below MIN_PAYOUT_SATS (${MIN_PAYOUT_SATS} sats). Use CPFP via the 1,000-sat anchor instead.`,
    );
  }
  return {
    destinationAddress: destCheck.address,
    destinationKind: destCheck.kind,
    denominationSats,
    feeRateSatPerVb,
    feeSats,
    anchorSats: CPFP_ANCHOR_SATS,
    payoutSats,
    sequenceHex: `0x${EXIT_SEQUENCE.toString(16)}`,
    bip125Rbf: EXIT_SEQUENCE <= 0xfffffffd,
    bip65CltvEnabled: EXIT_SEQUENCE !== 0xffffffff,
    locktime: cltvHeight,
    maxVsizeVb: EXIT_TX_MAX_VSIZE_VB,
  };
}

export function planRbfBump({
  denominationSats,
  previousFeeRate,
  newFeeRate,
  destinationAddress,
  network = "signet",
  cltvHeight,
}) {
  if (!Number.isInteger(newFeeRate) || newFeeRate <= previousFeeRate) {
    throw new Error("RBF fee rate must strictly exceed the previous fee rate");
  }
  const previous = planUnilateralExit({
    denominationSats,
    feeRateSatPerVb: previousFeeRate,
    destinationAddress,
    network,
    cltvHeight,
  });
  const replacement = planUnilateralExit({
    denominationSats,
    feeRateSatPerVb: newFeeRate,
    destinationAddress,
    network,
    cltvHeight,
  });
  return {
    previous,
    replacement,
    feeDeltaSats: replacement.feeSats - previous.feeSats,
  };
}

export function balanceFinalitySummary(state) {
  if (state === "vault_backed") {
    return {
      badge: "Vault-Backed — Sovereign Exit Ready",
      tone: "ok",
      exitWithoutOperators: true,
      c4Exposure: "None — your holder key is live on the L1 P2WSH UTXO.",
      summary:
        "You can unilaterally exit to any Bitcoin address after CLTV using only your 32-byte seed, even if every operator and server vanishes.",
    };
  }
  return {
    badge: "Shielded — Instant / Pending Rotation",
    tone: "warn",
    exitWithoutOperators: false,
    c4Exposure:
      "Disclosed C4 intra-epoch exposure until the next batched L1 vault rotation confirms with your holder pubkey.",
    summary:
      "Spendable privately inside the pool right away. Wait for L1 vault rotation confirmation before treating funds as cold-exit final.",
  };
}

export function formatCliCommand({
  network = "signet",
  quorumHexList,
  destinationAddress,
  atHeight,
  feeRate,
  rbfFeeRate,
  cltvDelayBlocks = SIGNET_REHEARSAL_CLTV_DELAY,
}) {
  const normalizedNetwork = normalizeRehearsalNetwork(network);
  if (
    !Array.isArray(quorumHexList) ||
    quorumHexList.length !== 3 ||
    !quorumHexList.every((pk) => typeof pk === "string" && /^[0-9a-f]{66}$/i.test(pk))
  ) {
    throw new Error("quorumHexList must contain exactly 3 66-hex compressed pubkeys");
  }
  const destCheck = validateDestinationAddress(destinationAddress, normalizedNetwork);
  if (!destCheck.valid) {
    throw new Error(`Invalid destinationAddress for CLI command: ${destCheck.reason}`);
  }
  for (const [label, val] of [
    ["atHeight", atHeight],
    ["feeRate", feeRate],
    ["cltvDelayBlocks", cltvDelayBlocks],
  ]) {
    if (!Number.isSafeInteger(val) || val <= 0) {
      throw new Error(`${label} must be a positive safe integer`);
    }
  }
  if (rbfFeeRate !== undefined && (!Number.isSafeInteger(rbfFeeRate) || rbfFeeRate < 0)) {
    throw new Error("rbfFeeRate must be a non-negative safe integer");
  }
  const safeQuorum = quorumHexList.map((pk) => pk.toLowerCase()).join(",");
  const rbfFlag = rbfFeeRate > feeRate ? ` --rbf-fee-rate ${rbfFeeRate}` : "";
  return [
    `mastercoin-shielded-exit exit-recover \\`,
    `  --network ${normalizedNetwork} \\`,
    `  --seed-file ./my-signet-seed.hex \\`,
    `  --quorum ${safeQuorum} \\`,
    `  --utxos-file ./signet-vault-utxos.json \\`,
    `  --payout-address ${destCheck.address} \\`,
    `  --at-height ${atHeight} \\`,
    `  --fee-rate ${feeRate}${rbfFlag} \\`,
    `  --cltv-delays ${cltvDelayBlocks},26208`,
  ].join("\n");
}
