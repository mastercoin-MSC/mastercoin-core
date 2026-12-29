// Read-only public balance lookup. This page never opens the wallet vault,
// never loads the WASM key module, and never sends anything except a
// checksum-valid mainnet Bitcoin address.

const LOOKUP_TIMEOUT_MS = 12000;
const OMNI_ADDR_URL = "https://api.omniexplorer.info/v1/address/addr/";
const MEMPOOL_ADDR_URL = "https://mempool.space/api/address/";

const BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

function rotr(x, n) {
  return (x >>> n) | (x << (32 - n));
}

export function sha256(bytes) {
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
  const bitLen = bytes.length * 8;
  const withPad = new Uint8Array(((bytes.length + 9 + 63) >> 6) << 6);
  withPad.set(bytes);
  withPad[bytes.length] = 0x80;
  const view = new DataView(withPad.buffer);
  view.setUint32(withPad.length - 4, bitLen >>> 0);
  view.setUint32(withPad.length - 8, Math.floor(bitLen / 0x100000000));
  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const w = new Uint32Array(64);
  for (let i = 0; i < withPad.length; i += 64) {
    for (let t = 0; t < 16; t++) w[t] = view.getUint32(i + t * 4);
    for (let t = 16; t < 64; t++) {
      const s0 = rotr(w[t - 15], 7) ^ rotr(w[t - 15], 18) ^ (w[t - 15] >>> 3);
      const s1 = rotr(w[t - 2], 17) ^ rotr(w[t - 2], 19) ^ (w[t - 2] >>> 10);
      w[t] = (w[t - 16] + s0 + w[t - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let t = 0; t < 64; t++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + K[t] + w[t]) >>> 0;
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
  ov.setUint32(0, h0); ov.setUint32(4, h1); ov.setUint32(8, h2); ov.setUint32(12, h3);
  ov.setUint32(16, h4); ov.setUint32(20, h5); ov.setUint32(24, h6); ov.setUint32(28, h7);
  return out;
}

function ripemdF(j, x, y, z) {
  if (j < 16) return x ^ y ^ z;
  if (j < 32) return (x & y) | (~x & z);
  if (j < 48) return (x | ~y) ^ z;
  if (j < 64) return (x & z) | (y & ~z);
  return x ^ (y | ~z);
}

export function ripemd160(bytes) {
  const zl = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
  ];
  const zr = [
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
  ];
  const sl = [
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
  ];
  const sr = [
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
  ];
  const KL = [0x00000000, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e];
  const KR = [0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0x00000000];
  const bitLen = bytes.length * 8;
  const withPad = new Uint8Array(((bytes.length + 9 + 63) >> 6) << 6);
  withPad.set(bytes);
  withPad[bytes.length] = 0x80;
  const view = new DataView(withPad.buffer);
  view.setUint32(withPad.length - 8, bitLen >>> 0, true);
  view.setUint32(withPad.length - 4, Math.floor(bitLen / 0x100000000), true);
  let h0 = 0x67452301, h1 = 0xefcdab89, h2 = 0x98badcfe, h3 = 0x10325476, h4 = 0xc3d2e1f0;
  const x = new Uint32Array(16);
  const rol = (n, s) => (n << s) | (n >>> (32 - s));
  for (let i = 0; i < withPad.length; i += 64) {
    for (let t = 0; t < 16; t++) x[t] = view.getUint32(i + t * 4, true);
    let al = h0, bl = h1, cl = h2, dl = h3, el = h4;
    let ar = h0, br = h1, cr = h2, dr = h3, er = h4;
    for (let j = 0; j < 80; j++) {
      const tl = (rol((al + ripemdF(j, bl, cl, dl) + x[zl[j]] + KL[(j / 16) | 0]) >>> 0, sl[j]) + el) >>> 0;
      al = el; el = dl; dl = rol(cl, 10) >>> 0; cl = bl; bl = tl;
      const tr = (rol((ar + ripemdF(79 - j, br, cr, dr) + x[zr[j]] + KR[(j / 16) | 0]) >>> 0, sr[j]) + er) >>> 0;
      ar = er; er = dr; dr = rol(cr, 10) >>> 0; cr = br; br = tr;
    }
    const t = (h1 + cl + dr) >>> 0;
    h1 = (h2 + dl + er) >>> 0;
    h2 = (h3 + el + ar) >>> 0;
    h3 = (h4 + al + br) >>> 0;
    h4 = (h0 + bl + cr) >>> 0;
    h0 = t;
  }
  const out = new Uint8Array(20);
  const ov = new DataView(out.buffer);
  ov.setUint32(0, h0, true); ov.setUint32(4, h1, true); ov.setUint32(8, h2, true);
  ov.setUint32(12, h3, true); ov.setUint32(16, h4, true);
  return out;
}

function decodeBase58(str) {
  if (!str || str.length > 128) return null;
  let zeros = 0;
  while (zeros < str.length && str[zeros] === "1") zeros++;
  const bytes = [];
  for (let i = zeros; i < str.length; i++) {
    const val = BASE58.indexOf(str[i]);
    if (val < 0) return null;
    let carry = val;
    for (let j = 0; j < bytes.length; j++) {
      carry += bytes[j] * 58;
      bytes[j] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }
  const out = new Uint8Array(zeros + bytes.length);
  for (let i = 0; i < bytes.length; i++) out[out.length - 1 - i] = bytes[i];
  return out;
}

function base58CheckPayload(str) {
  const raw = decodeBase58(str);
  if (!raw || raw.length < 5) return null;
  const payload = raw.subarray(0, raw.length - 4);
  const checksum = raw.subarray(raw.length - 4);
  const expect = sha256(sha256(payload)).subarray(0, 4);
  for (let i = 0; i < 4; i++) if (checksum[i] !== expect[i]) return null;
  return payload;
}

function bech32Polymod(values) {
  let chk = 1;
  for (const v of values) {
    const b = chk >> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((b >> i) & 1) chk ^= BECH32_GEN[i];
  }
  return chk >>> 0;
}

function bech32HrpExpand(hrp) {
  const out = [];
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) >> 5);
  out.push(0);
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) & 31);
  return out;
}

function convertBits(data, from, to, pad) {
  let acc = 0, bits = 0;
  const out = [];
  const maxv = (1 << to) - 1;
  for (const value of data) {
    if (value < 0 || value >> from) return null;
    acc = (acc << from) | value;
    bits += from;
    while (bits >= to) {
      bits -= to;
      out.push((acc >> bits) & maxv);
    }
  }
  if (pad) {
    if (bits) out.push((acc << (to - bits)) & maxv);
  } else if (bits >= from || ((acc << (to - bits)) & maxv)) {
    return null;
  }
  return out;
}

function decodeBech32(addr) {
  if (addr.length < 8 || addr.length > 90) return null;
  const lower = addr.toLowerCase();
  const upper = addr.toUpperCase();
  if (addr !== lower && addr !== upper) return null;
  const s = lower;
  const pos = s.lastIndexOf("1");
  if (pos < 1 || pos + 7 > s.length) return null;
  const hrp = s.slice(0, pos);
  const data = [];
  for (const ch of s.slice(pos + 1)) {
    const v = BECH32.indexOf(ch);
    if (v < 0) return null;
    data.push(v);
  }
  const spec = bech32Polymod(bech32HrpExpand(hrp).concat(data));
  let encoding = null;
  if (spec === 1) encoding = "bech32";
  else if (spec === 0x2bc830a3) encoding = "bech32m";
  if (!encoding) return null;
  return { hrp, data: data.slice(0, -6), encoding };
}

function looksLikeSecret(raw) {
  const trimmed = raw.trim();
  if (!trimmed) return false;
  const compact = trimmed.replace(/[^A-Za-z0-9]+/g, "");
  const compactLower = compact.toLowerCase();
  if (compactLower.startsWith("mscseed1")) return true;
  if (/^(xprv|yprv|zprv|tprv|uprv|vprv)/i.test(compact)) return true;
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) return true;
  if (/mcw[_-]?base64|mcw1|"mnemonic"\s*:|"passphrase"\s*:/i.test(trimmed)) return true;
  if (/^6P[1-9A-HJ-NP-Za-km-z]{56}$/.test(compact)) return true;
  const hexCompact = compact.replace(/^0x/i, "");
  if (/^[0-9a-fA-F]{64}$/.test(hexCompact)) return true;
  const words = trimmed.split(/[^A-Za-z0-9]+/).filter((part) => /^[A-Za-z]+$/.test(part));
  if (words.length >= 12) return true;
  if (/^[5KL][1-9A-HJ-NP-Za-km-z]{50,51}$/.test(compact) && base58CheckPayload(compact)) return true;
  return false;
}

function looksLikePrivateAddress(raw) {
  return raw.trim().toLowerCase().startsWith("msc1");
}

export function inspectLookupInput(raw) {
  const trimmed = String(raw ?? "").trim();
  if (!trimmed) {
    return { ok: false, reason: "empty", message: "Paste a Bitcoin address." };
  }
  if (looksLikeSecret(trimmed)) {
    return {
      ok: false,
      reason: "secret",
      clear: true,
      message:
        "That looks like a recovery phrase, recovery code, or private key. It was cleared and was not sent. Paste a public Bitcoin address only.",
    };
  }
  let rejected;
  if (looksLikePrivateAddress(trimmed)) {
    rejected = {
      ok: false,
      reason: "private",
      message:
        "This is a prototype private address. It has no public balance to look up. Paste a regular Bitcoin address that starts with 1, 3, or bc1.",
    };
  } else {
    const checked = validateMainnetAddress(trimmed);
    if (checked.ok) return { ok: true, address: checked.address, kind: checked.kind };
    rejected = checked;
  }
  if (trimmed.length > 90) {
    return {
      ok: false,
      reason: rejected.reason || "invalid",
      clear: true,
      message: rejected.message || "This address is not valid.",
    };
  }
  return rejected;
}

export function validateMainnetAddress(raw) {
  const addr = String(raw ?? "").trim();
  if (!addr) return { ok: false, reason: "empty", message: "Paste a Bitcoin address." };
  if (addr.length > 90) {
    return { ok: false, reason: "invalid", message: "This address is not valid." };
  }
  if (/^[13]/.test(addr)) {
    const payload = base58CheckPayload(addr);
    if (!payload || payload.length !== 21) {
      return { ok: false, reason: "invalid", message: "This address is not valid." };
    }
    if (payload[0] === 0x00) return { ok: true, address: addr, kind: "p2pkh" };
    if (payload[0] === 0x05) return { ok: true, address: addr, kind: "p2sh" };
    return {
      ok: false,
      reason: "network",
      message: "This lookup is for mainnet Bitcoin addresses only.",
    };
  }
  if (/^bc1/i.test(addr)) {
    const decoded = decodeBech32(addr);
    if (!decoded || decoded.hrp !== "bc" || decoded.data.length < 1) {
      return { ok: false, reason: "invalid", message: "This address is not valid." };
    }
    const version = decoded.data[0];
    const program = convertBits(decoded.data.slice(1), 5, 8, false);
    if (!program) return { ok: false, reason: "invalid", message: "This address is not valid." };
    if (version === 0) {
      if (decoded.encoding !== "bech32" || (program.length !== 20 && program.length !== 32)) {
        return { ok: false, reason: "invalid", message: "This address is not valid." };
      }
    } else if (version >= 1 && version <= 16) {
      if (decoded.encoding !== "bech32m" || program.length < 2 || program.length > 40) {
        return { ok: false, reason: "invalid", message: "This address is not valid." };
      }
    } else {
      return { ok: false, reason: "invalid", message: "This address is not valid." };
    }
    return { ok: true, address: addr.toLowerCase(), kind: version === 0 ? "witness_v0" : "witness_v1plus" };
  }
  if (/^(tb1|[mn2])/i.test(addr)) {
    return {
      ok: false,
      reason: "network",
      message: "This lookup is for mainnet Bitcoin addresses only.",
    };
  }
  return { ok: false, reason: "invalid", message: "This address is not valid." };
}

export function parseIntegerString(value) {
  if (typeof value === "number") {
    if (!Number.isInteger(value) || value < 0 || !Number.isSafeInteger(value)) return null;
    return BigInt(value);
  }
  if (typeof value !== "string") return null;
  if (!/^(0|[1-9][0-9]*)$/.test(value)) return null;
  return BigInt(value);
}

export function formatBaseUnits(amount, divisible) {
  const n = typeof amount === "bigint" ? amount : parseIntegerString(String(amount));
  if (n === null || n < 0n) return null;
  if (!divisible) return n.toString(10);
  const digits = n.toString(10).padStart(9, "0");
  const whole = digits.slice(0, -8).replace(/^0+(?=\d)/, "") || "0";
  const frac = digits.slice(-8).replace(/0+$/, "");
  return frac ? `${whole}.${frac}` : whole;
}

function unavailable(source) {
  return { ok: false, source, status: "unavailable" };
}

function tokenLabel(id, entry) {
  if (id === 1) return "MSC";
  if (id === 2) return "TMSC";
  const name =
    (entry.propertyinfo && typeof entry.propertyinfo.name === "string" && entry.propertyinfo.name) ||
    (typeof entry.symbol === "string" && entry.symbol) ||
    "Token";
  return `${name} (property ${id})`;
}

export function parseOmniExplorerBalance(payload) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return unavailable("OmniExplorer");
  }
  if (payload.error === true) return unavailable("OmniExplorer");
  if (!Array.isArray(payload.balance)) return unavailable("OmniExplorer");
  const tokens = [];
  const seen = new Set();
  for (const entry of payload.balance) {
    if (!entry || typeof entry !== "object") return unavailable("OmniExplorer");
    const idNum = Number(entry.id);
    if (!Number.isInteger(idNum) || idNum < 0) return unavailable("OmniExplorer");
    if (idNum === 0 || String(entry.symbol || "").toUpperCase() === "BTC") continue;
    if (seen.has(idNum)) return unavailable("OmniExplorer");
    seen.add(idNum);
    if (entry.error === true) {
      tokens.push({
        id: idNum,
        label: tokenLabel(idNum, entry),
        status: "unavailable",
      });
      continue;
    }
    if (typeof entry.divisible !== "boolean") return unavailable("OmniExplorer");
    const value = parseIntegerString(entry.value);
    if (value === null) return unavailable("OmniExplorer");
    const reserved = entry.reserved == null ? 0n : parseIntegerString(entry.reserved);
    const frozen = entry.frozen == null ? 0n : parseIntegerString(entry.frozen);
    if (reserved === null || frozen === null) return unavailable("OmniExplorer");
    const formatted = formatBaseUnits(value, entry.divisible);
    if (formatted === null) return unavailable("OmniExplorer");
    tokens.push({
      id: idNum,
      label: tokenLabel(idNum, entry),
      status: "ok",
      divisible: entry.divisible,
      value: value.toString(10),
      formatted,
      reserved: reserved.toString(10),
      reservedFormatted: reserved === 0n ? null : formatBaseUnits(reserved, entry.divisible),
      frozen: frozen.toString(10),
      frozenFormatted: frozen === 0n ? null : formatBaseUnits(frozen, entry.divisible),
    });
  }
  if (!seen.has(1)) {
    tokens.unshift({
      id: 1,
      label: "MSC",
      status: "ok",
      divisible: true,
      value: "0",
      formatted: "0",
      reserved: "0",
      reservedFormatted: null,
      frozen: "0",
      frozenFormatted: null,
    });
  }
  if (!seen.has(2)) {
    const tmsc = {
      id: 2,
      label: "TMSC",
      status: "ok",
      divisible: true,
      value: "0",
      formatted: "0",
      reserved: "0",
      reservedFormatted: null,
      frozen: "0",
      frozenFormatted: null,
    };
    const mscIdx = tokens.findIndex((t) => t.id === 1);
    tokens.splice(mscIdx + 1, 0, tmsc);
  }
  tokens.sort((a, b) => a.id - b.id);
  return { ok: true, source: "OmniExplorer", status: "ok", tokens };
}

export function parseEsploraAddress(payload, expectedAddress) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return unavailable("mempool.space");
  }
  if (typeof payload.address !== "string" || !expectedAddress || payload.address !== expectedAddress) {
    return unavailable("mempool.space");
  }
  const chain = payload.chain_stats;
  if (!chain || typeof chain !== "object") return unavailable("mempool.space");
  const funded = parseIntegerString(chain.funded_txo_sum);
  const spent = parseIntegerString(chain.spent_txo_sum);
  if (funded === null || spent === null || funded < spent) return unavailable("mempool.space");
  const confirmed = funded - spent;
  let unconfirmed = 0n;
  if (payload.mempool_stats && typeof payload.mempool_stats === "object") {
    const mFunded = parseIntegerString(payload.mempool_stats.funded_txo_sum);
    const mSpent = parseIntegerString(payload.mempool_stats.spent_txo_sum);
    if (mFunded === null || mSpent === null) return unavailable("mempool.space");
    unconfirmed = mFunded - mSpent;
  }
  return {
    ok: true,
    source: "mempool.space",
    status: "ok",
    confirmedSats: confirmed.toString(10),
    confirmedFormatted: formatBaseUnits(confirmed, true),
    unconfirmedSats: unconfirmed.toString(10),
    unconfirmedFormatted: unconfirmed === 0n ? null : formatBaseUnits(unconfirmed < 0n ? -unconfirmed : unconfirmed, true),
    unconfirmedNegative: unconfirmed < 0n,
  };
}

async function fetchWithTimeout(fetchImpl, url, init, timeoutMs) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    return await fetchImpl(url, { ...init, signal: ctrl.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function readJson(resp) {
  if (!resp || typeof resp !== "object") throw new Error("bad response");
  if (!resp.ok) throw new Error("http error");
  const text = await resp.text();
  return JSON.parse(text);
}

// Swap-in point for a later mastercoin-indexer backend. Callers only use
// lookup(address) and read { tokens, btc } independently.
export function createPublicBalanceProvider(options = {}) {
  const fetchImpl = options.fetchImpl || fetch;
  const timeoutMs = options.timeoutMs ?? LOOKUP_TIMEOUT_MS;
  const omniUrl = options.omniUrl || OMNI_ADDR_URL;
  const btcBase = options.btcBaseUrl || MEMPOOL_ADDR_URL;
  return {
    id: "omniexplorer+mempool.space",
    async lookup(address) {
      const checked = inspectLookupInput(address);
      if (!checked.ok) {
        return { tokens: unavailable("OmniExplorer"), btc: unavailable("mempool.space"), refused: checked };
      }
      const addr = checked.address;
      const tokensP = (async () => {
        try {
          const body = new URLSearchParams();
          body.set("addr", addr);
          const resp = await fetchWithTimeout(
            fetchImpl,
            omniUrl,
            {
              method: "POST",
              headers: { "Content-Type": "application/x-www-form-urlencoded" },
              body,
              credentials: "omit",
              referrerPolicy: "no-referrer",
              cache: "no-store",
            },
            timeoutMs
          );
          return parseOmniExplorerBalance(await readJson(resp));
        } catch (_) {
          return unavailable("OmniExplorer");
        }
      })();
      const btcP = (async () => {
        try {
          const resp = await fetchWithTimeout(
            fetchImpl,
            btcBase + encodeURIComponent(addr),
            {
              method: "GET",
              credentials: "omit",
              referrerPolicy: "no-referrer",
              cache: "no-store",
            },
            timeoutMs
          );
          return parseEsploraAddress(await readJson(resp), addr);
        } catch (_) {
          return unavailable("mempool.space");
        }
      })();
      const [tokens, btc] = await Promise.all([tokensP, btcP]);
      return { tokens, btc };
    },
  };
}

function $(id) {
  return document.getElementById(id);
}

function setText(id, text) {
  const el = $(id);
  if (el) el.textContent = text;
}

function clearResults() {
  const box = $("lookup-results");
  if (!box) return;
  while (box.firstChild) box.removeChild(box.firstChild);
  box.classList.add("hidden");
}

function addResultRow(parent, label, value) {
  const row = document.createElement("div");
  row.className = "lookup-row";
  const left = document.createElement("span");
  left.textContent = label;
  const right = document.createElement("strong");
  right.textContent = value;
  row.appendChild(left);
  row.appendChild(right);
  parent.appendChild(row);
}

function renderResults(address, result) {
  const box = $("lookup-results");
  if (!box) return;
  while (box.firstChild) box.removeChild(box.firstChild);
  box.classList.remove("hidden");

  const addrLine = document.createElement("p");
  addrLine.className = "mono";
  addrLine.id = "lookup-shown-addr";
  addrLine.textContent = address;
  box.appendChild(addrLine);

  const tokenHead = document.createElement("h3");
  tokenHead.textContent = "Mastercoin tokens, reported by OmniExplorer";
  box.appendChild(tokenHead);
  if (!result.tokens.ok) {
    const p = document.createElement("p");
    p.id = "lookup-tokens-status";
    p.className = "result-chip";
    p.textContent = "Unavailable";
    box.appendChild(p);
  } else {
    const list = document.createElement("div");
    list.id = "lookup-token-list";
    list.className = "lookup-list";
    for (const token of result.tokens.tokens) {
      if (token.status !== "ok") {
        addResultRow(list, token.label, "Unavailable");
        continue;
      }
      addResultRow(list, token.label, token.formatted);
      if (token.reservedFormatted) addResultRow(list, `${token.label} reserved`, token.reservedFormatted);
      if (token.frozenFormatted) addResultRow(list, `${token.label} frozen`, token.frozenFormatted);
    }
    box.appendChild(list);
  }

  const btcHead = document.createElement("h3");
  btcHead.textContent = "Bitcoin, reported by mempool.space";
  box.appendChild(btcHead);
  const btcLine = document.createElement("p");
  btcLine.id = "lookup-btc-status";
  btcLine.className = "result-chip";
  if (!result.btc.ok) {
    btcLine.textContent = "Unavailable";
  } else {
    btcLine.textContent = `${result.btc.confirmedFormatted} BTC`;
    if (result.btc.unconfirmedFormatted) {
      btcLine.textContent += result.btc.unconfirmedNegative
        ? ` (unconfirmed outgoing ${result.btc.unconfirmedFormatted} BTC)`
        : ` (unconfirmed ${result.btc.unconfirmedFormatted} BTC)`;
    }
  }
  box.appendChild(btcLine);
}

export function createLookupSession() {
  let seq = 0;
  return {
    start() {
      seq += 1;
      return seq;
    },
    isCurrent(id) {
      return id === seq;
    },
  };
}

const lookupSession = createLookupSession();

async function runLookup() {
  const input = $("lookup-addr");
  const banner = $("lookup-banner");
  if (!input || !banner) return;
  const seq = lookupSession.start();
  const inspected = inspectLookupInput(input.value);
  banner.classList.remove("hidden", "error");
  clearResults();
  if (!inspected.ok) {
    if (inspected.clear) input.value = "";
    banner.textContent = inspected.message;
    banner.classList.add("error");
    return;
  }
  banner.textContent = "Looking up the address…";
  const provider = createPublicBalanceProvider();
  const result = await provider.lookup(inspected.address);
  if (!lookupSession.isCurrent(seq)) return;
  if (result.refused) {
    banner.textContent = result.refused.message;
    banner.classList.add("error");
    return;
  }
  if (!result.tokens.ok && !result.btc.ok) {
    banner.textContent = "Both balance services are unavailable right now.";
    banner.classList.add("error");
  } else if (!result.tokens.ok || !result.btc.ok) {
    banner.textContent = "One balance service is unavailable. The other result is shown below.";
  } else {
    banner.textContent = "These amounts are reported by OmniExplorer and mempool.space. This page cannot move funds.";
  }
  renderResults(inspected.address, result);
}

function bootLookup() {
  if (
    typeof location !== "undefined" &&
    location.protocol === "http:" &&
    !["localhost", "127.0.0.1", "[::1]"].includes(location.hostname)
  ) {
    location.replace("https:" + location.href.slice("http:".length));
  }
  const form = $("lookup-form");
  if (!form) return;
  form.addEventListener("submit", (ev) => {
    ev.preventDefault();
    runLookup();
  });
}

if (typeof document !== "undefined") {
  bootLookup();
}
