"use strict";
var ATOMIC_PER_COIN = 100000000n;
var MIN_ATOMIC = 1n;
var MAX_ATOMIC = 9223372036854775807n;
var BUYER_PROTECTION_BPS = 50n;
var UNDO_WINDOW_MINUTES = 45;
var COMMERCE_URI_CS_DOMAIN = "Mastercoin:CommerceLinkCS:v1\0";
var MAX_COMMERCE_URI_LEN = 2048;
var ESCROW_TIMEOUT_MIN_BLOCKS = 6;
var ESCROW_TIMEOUT_MAX_BLOCKS = 100800;

function parseAtomic(text) {
  if (typeof text !== "string") { throw new Error("amount must be a string"); }
  var t = text.trim();
  if (!/^(0|[1-9][0-9]*)(\.[0-9]{1,8})?$/.test(t)) { throw new Error("invalid 8-decimal amount"); }
  var parts = t.split(".");
  var whole = BigInt(parts[0]);
  var frac = parts.length > 1 ? BigInt((parts[1] + "00000000").slice(0, 8)) : 0n;
  var total = whole * ATOMIC_PER_COIN + frac;
  if (total < MIN_ATOMIC || total > MAX_ATOMIC) {
    throw new Error("amount out of canonical bounds 1..9223372036854775807");
  }
  return total;
}
function formatAtomic(value) {
  var v = BigInt(value);
  var neg = v < 0n;
  if (neg) { v = -v; }
  var whole = v / ATOMIC_PER_COIN;
  var frac = v % ATOMIC_PER_COIN;
  return (neg ? "-" : "") + whole.toString() + "." + frac.toString().padStart(8, "0");
}
function feeAtomic(amount, mode) {
  var a = BigInt(amount);
  if (mode === "protection") { return (a * BUYER_PROTECTION_BPS) / 10000n; }
  return 0n; // direct and escrow adaptor are 0%
}
function checkoutSummary(amountText, mode) {
  var subtotal = parseAtomic(amountText);
  var fee = feeAtomic(subtotal, mode);
  var labels = { direct: "0% Direct", protection: "+0.5% Buyer Protection", escrow: "0%-Escrow Digital Adaptor" };
  return { mode: mode, modeLabel: labels[mode] || labels.direct, subtotal: formatAtomic(subtotal),
    fee: formatAtomic(fee), total: formatAtomic(subtotal + fee), gas: "0.00000000",
    gasLabel: "0 BTC Sponsored Gas", undoWindowMinutes: UNDO_WINDOW_MINUTES };
}
function splitPayout(totalAtomic, sharesBps) {
  var total;
  if (typeof totalAtomic === "bigint") {
    total = totalAtomic;
  } else if (typeof totalAtomic === "number" && Number.isInteger(totalAtomic)) {
    total = BigInt(totalAtomic);
  } else if (typeof totalAtomic === "string" && /^(0|[1-9][0-9]*)$/.test(totalAtomic.trim())) {
    total = BigInt(totalAtomic.trim());
  } else {
    throw new Error("totalAtomic must be a canonical integer");
  }
  if (total < MIN_ATOMIC || total > MAX_ATOMIC) {
    throw new Error("totalAtomic out of canonical bounds 1..9223372036854775807");
  }
  if (!Array.isArray(sharesBps) || sharesBps.length === 0) {
    throw new Error("shares must be a non-empty array");
  }
  var bpsList = [];
  var sum = 0;
  var expectObjects = typeof sharesBps[0] === "object" && sharesBps[0] !== null;
  var seenLegs = Object.create(null);
  for (var i = 0; i < sharesBps.length; i++) {
    var entry = sharesBps[i];
    var bps;
    if (expectObjects) {
      if (typeof entry !== "object" || entry === null || Array.isArray(entry)) {
        throw new Error("invalid payout leg object");
      }
      var legId = typeof entry.id === "string" ? entry.id.trim()
        : (typeof entry.recipient === "string" ? entry.recipient.trim() : "");
      if (!legId) { throw new Error("payout leg id/recipient required"); }
      if (seenLegs[legId]) { throw new Error("duplicate payout leg: " + legId); }
      seenLegs[legId] = true;
      bps = entry.bps;
    } else {
      bps = entry;
    }
    if (typeof bps !== "number" || !Number.isInteger(bps) || bps < 0 || bps > 10000) {
      throw new Error("each share must be an integer in 0..10000 bps");
    }
    sum += bps;
    bpsList.push(bps);
  }
  if (sum !== 10000) { throw new Error("shares must sum to 10000 bps"); }
  var lastNonZeroIdx = -1;
  for (var j = bpsList.length - 1; j >= 0; j--) {
    if (bpsList[j] > 0) { lastNonZeroIdx = j; break; }
  }
  var out = new Array(bpsList.length);
  var used = 0n;
  for (var k = 0; k < bpsList.length; k++) {
    if (bpsList[k] === 0) {
      out[k] = 0n;
    } else if (k !== lastNonZeroIdx) {
      var share = (total * BigInt(bpsList[k])) / 10000n;
      out[k] = share;
      used += share;
    }
  }
  out[lastNonZeroIdx] = total - used;
  return out; // BigInt parts; sum(out) === total exactly; 0-bps legs always receive 0n
}
function trustTier(verifiedTrades) {
  var n = Number(verifiedTrades) || 0;
  if (n >= 50) { return "Trusted Merchant"; }
  if (n >= 10) { return "Established Trader"; }
  if (n >= 1) { return "Verified Trader"; }
  return "Newcomer";
}
function trustStripText(verifiedTrades) {
  var n = Number(verifiedTrades) || 0;
  return "Trust: " + trustTier(n) + " · " + n + " verified trades";
}
function buildReceipt(order, disclosure) {
  var r = { type: "freebay-receipt", version: 1 };
  if (disclosure.seller) {
    if (typeof order.seller !== "string" || !order.seller.trim()) {
      throw new Error("seller required when seller disclosure is enabled");
    }
    r.seller = order.seller.trim();
  }
  if (disclosure.amount) { r.amount = formatAtomic(parseAtomic(order.amount)); }
  if (disclosure.memo) { r.memo = String(order.memo || ""); }
  return r; // selective disclosure: omitted fields are absent, never null-filled
}
function createPassport(name, seller) {
  var cleanName = String(name || "my-store").trim();
  var cleanSeller = String(seller || "").trim();
  var p = { type: "freebay-storefront-passport", version: 1, name: cleanName, seller: cleanSeller };
  return validatePassport(p);
}
function validatePassport(obj) {
  if (typeof obj !== "object" || obj === null || Array.isArray(obj)) {
    throw new Error("passport must be a JSON object");
  }
  if (obj.type !== "freebay-storefront-passport") {
    throw new Error("not a Freebay passport");
  }
  if (obj.version !== 1) {
    throw new Error("unsupported passport version");
  }
  if (typeof obj.name !== "string") {
    throw new Error("passport name must be a string");
  }
  if (/[\x00-\x1f\x7f]/.test(obj.name)) {
    throw new Error("passport name contains control characters");
  }
  var name = obj.name.trim();
  if (!name || name.length > 128) {
    throw new Error("passport name must be 1..128 characters");
  }
  if (obj.seller !== undefined && typeof obj.seller !== "string") {
    throw new Error("passport seller must be a string");
  }
  var sellerRaw = obj.seller === undefined ? "" : obj.seller;
  if (/[\x00-\x1f\x7f]/.test(sellerRaw)) {
    throw new Error("passport seller contains control characters");
  }
  var seller = sellerRaw.trim();
  if (seller.length > 128) {
    throw new Error("passport seller exceeds 128 characters");
  }
  return { type: "freebay-storefront-passport", version: 1, name: name, seller: seller };
}

// ---------------------------------------------------------------------------
// Pure-JS FIPS 180-4 SHA-256 & Canonical commerce_link.rs URI Builder
// ---------------------------------------------------------------------------

var SHA256_K = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
];

function utf8ToBytes(str) {
  var s = String(str);
  var out = [];
  for (var i = 0; i < s.length; i++) {
    var cp = s.charCodeAt(i);
    if (cp >= 0xd800 && cp <= 0xdbff && i + 1 < s.length) {
      var lo = s.charCodeAt(i + 1);
      if (lo >= 0xdc00 && lo <= 0xdfff) {
        cp = 0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00);
        i++;
      }
    }
    if (cp < 0x80) {
      out.push(cp);
    } else if (cp < 0x800) {
      out.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
    } else if (cp < 0x10000) {
      out.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
    } else {
      out.push(
        0xf0 | (cp >> 18),
        0x80 | ((cp >> 12) & 0x3f),
        0x80 | ((cp >> 6) & 0x3f),
        0x80 | (cp & 0x3f)
      );
    }
  }
  return new Uint8Array(out);
}

function sha256Bytes(data) {
  var msg = data instanceof Uint8Array ? data : utf8ToBytes(data);
  var len = msg.length;
  var bitLenHi = Math.floor(len / 0x20000000);
  var bitLenLo = (len << 3) >>> 0;
  var totalLen = ((len + 9 + 63) & ~63);
  var buf = new Uint8Array(totalLen);
  buf.set(msg);
  buf[len] = 0x80;
  var dv = new DataView(buf.buffer);
  dv.setUint32(totalLen - 8, bitLenHi, false);
  dv.setUint32(totalLen - 4, bitLenLo, false);

  var h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  var h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  var w = new Uint32Array(64);

  for (var off = 0; off < totalLen; off += 64) {
    for (var i = 0; i < 16; i++) { w[i] = dv.getUint32(off + i * 4, false); }
    for (var i2 = 16; i2 < 64; i2++) {
      var s0 = ((w[i2 - 15] >>> 7) | (w[i2 - 15] << 25)) ^ ((w[i2 - 15] >>> 18) | (w[i2 - 15] << 14)) ^ (w[i2 - 15] >>> 3);
      var s1 = ((w[i2 - 2] >>> 17) | (w[i2 - 2] << 15)) ^ ((w[i2 - 2] >>> 19) | (w[i2 - 2] << 13)) ^ (w[i2 - 2] >>> 10);
      w[i2] = (w[i2 - 16] + s0 + w[i2 - 7] + s1) >>> 0;
    }
    var a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (var r = 0; r < 64; r++) {
      var S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      var ch = (e & f) ^ ((~e) & g);
      var t1 = (h + S1 + ch + SHA256_K[r] + w[r]) >>> 0;
      var S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      var maj = (a & b) ^ (a & c) ^ (b & c);
      var t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }
  var digest = new Uint8Array(32);
  var outView = new DataView(digest.buffer);
  outView.setUint32(0, h0, false); outView.setUint32(4, h1, false);
  outView.setUint32(8, h2, false); outView.setUint32(12, h3, false);
  outView.setUint32(16, h4, false); outView.setUint32(20, h5, false);
  outView.setUint32(24, h6, false); outView.setUint32(28, h7, false);
  return digest;
}

function bytesToHex(bytes) {
  var hex = "";
  for (var i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

function commerceLinkChecksum(payloadWithoutCs) {
  var dom = utf8ToBytes(COMMERCE_URI_CS_DOMAIN);
  var body = utf8ToBytes(payloadWithoutCs);
  var pre = new Uint8Array(dom.length + body.length);
  pre.set(dom, 0);
  pre.set(body, dom.length);
  return bytesToHex(sha256Bytes(pre).slice(0, 4));
}

function isValidToken(s, maxLen) {
  return typeof s === "string" && s.length > 0 && s.length <= maxLen && /^[A-Za-z0-9._:-]+$/.test(s);
}

function isCompressedPubkeyHex(s) {
  return typeof s === "string" && /^0[23][0-9a-f]{64}$/.test(s);
}

function buildCommerceLinkUri(opts) {
  if (typeof opts !== "object" || opts === null) { throw new Error("commerce link options required"); }
  var kind = opts.kind || "pay";
  if (kind !== "pay" && kind !== "escrow") { throw new Error("kind must be 'pay' or 'escrow'"); }
  var pk = typeof opts.pk === "string" ? opts.pk.trim() : "";
  if (!isCompressedPubkeyHex(pk)) { throw new Error("pk must be 33-byte compressed secp256k1 pubkey (66 lowercase hex chars)"); }
  var asset = typeof opts.asset === "string" ? opts.asset.trim() : "";
  if (!isValidToken(asset, 32)) { throw new Error("invalid settle asset token"); }
  var amt;
  if (typeof opts.amt === "bigint") {
    amt = opts.amt;
  } else if (typeof opts.amt === "string" && /^(0|[1-9][0-9]*)$/.test(opts.amt.trim())) {
    amt = BigInt(opts.amt.trim());
  } else if (typeof opts.amt === "number" && Number.isInteger(opts.amt)) {
    amt = BigInt(opts.amt);
  } else {
    throw new Error("amt must be a canonical integer");
  }
  if (amt < MIN_ATOMIC || amt > MAX_ATOMIC) { throw new Error("amt out of canonical bounds 1..9223372036854775807"); }
  var net = typeof opts.net === "string" ? opts.net.trim() : "";
  if (net !== "mainnet" && net !== "signet" && net !== "regtest") {
    throw new Error("net must be mainnet, signet, or regtest");
  }
  var rawRails = Array.isArray(opts.rails) ? opts.rails
    : (typeof opts.rails === "string" ? opts.rails.split(",") : []);
  var rails = [];
  var seenRails = Object.create(null);
  for (var i = 0; i < rawRails.length; i++) {
    var r = String(rawRails[i]).trim();
    if (!isValidToken(r, 32)) { throw new Error("invalid rail token"); }
    if (seenRails[r]) { throw new Error("duplicate rail token: " + r); }
    seenRails[r] = true;
    rails.push(r);
  }
  if (rails.length === 0 || rails.length > 16) { throw new Error("rails must contain 1..16 entries"); }
  var exp;
  if (typeof opts.exp === "bigint") {
    exp = opts.exp;
  } else if (typeof opts.exp === "number" && Number.isInteger(opts.exp)) {
    exp = BigInt(opts.exp);
  } else if (typeof opts.exp === "string" && /^[1-9][0-9]*$/.test(opts.exp.trim())) {
    exp = BigInt(opts.exp.trim());
  } else {
    throw new Error("exp must be a positive unix timestamp");
  }
  if (exp <= 0n || exp > 18446744073709551615n) { throw new Error("exp out of u64 bounds"); }

  var body = "mastercoin://" + kind + "?pk=" + pk + "&asset=" + asset + "&amt=" + amt.toString()
    + "&net=" + net + "&rails=" + rails.join(",") + "&exp=" + exp.toString();

  if (opts.onion !== undefined && opts.onion !== null && opts.onion !== "") {
    var onion = String(opts.onion).trim();
    if (!isValidToken(onion, 96)) { throw new Error("invalid onion endpoint"); }
    body += "&onion=" + onion;
  }
  if (opts.memo !== undefined && opts.memo !== null && opts.memo !== "") {
    var memo = String(opts.memo).trim();
    if (!/^[0-9a-f]{64}$/.test(memo)) { throw new Error("memo must be 64 lowercase hex chars (32-byte hash)"); }
    body += "&memo=" + memo;
  }
  if (kind === "escrow") {
    var arb = typeof opts.arb === "string" ? opts.arb.trim() : "";
    if (!isCompressedPubkeyHex(arb)) { throw new Error("arb must be 33-byte compressed pubkey hex"); }
    if (arb === pk) { throw new Error("arb must differ from pk (no self-arbitration)"); }
    var to = opts.to;
    if (typeof to !== "number" || !Number.isInteger(to) || to < ESCROW_TIMEOUT_MIN_BLOCKS || to > ESCROW_TIMEOUT_MAX_BLOCKS) {
      throw new Error("escrow timeout_blocks outside 6..100800");
    }
    var fee = opts.fee;
    if (typeof fee !== "number" || !Number.isInteger(fee) || fee < 0 || fee > 1000) {
      throw new Error("escrow arbiter_fee_bps outside 0..1000");
    }
    body += "&arb=" + arb + "&to=" + to + "&fee=" + fee;
  } else if (opts.arb !== undefined || opts.to !== undefined || opts.fee !== undefined) {
    throw new Error("escrow terms (arb/to/fee) are not allowed on mastercoin://pay");
  }

  var sig = typeof opts.sig === "string" ? opts.sig.trim() : "";
  var signed = false;
  if (sig.length > 0) {
    if (!/^30[0-9a-f]{14,144}$/.test(sig) || sig.length % 2 !== 0) {
      throw new Error("sig must be lowercase hex DER ECDSA signature");
    }
    body += "&sig=" + sig;
    signed = true;
  }
  var cs = commerceLinkChecksum(body);
  var uri = body + "&cs=" + cs;
  if (uri.length > MAX_COMMERCE_URI_LEN) { throw new Error("commerce URI exceeds 2048 bytes"); }
  return {
    uri: uri,
    checksum: cs,
    signed: signed,
    label: signed
      ? "Signed Commerce Link (checksum verified; verify ECDSA sig in wallet)"
      : "UNSIGNED DRAFT — sign with merchant wallet key before publishing"
  };
}

function verifyCommerceLinkChecksum(uri) {
  if (typeof uri !== "string" || uri.length === 0 || uri.length > MAX_COMMERCE_URI_LEN) {
    throw new Error("commerce URI length invalid");
  }
  if (!/^[\x21-\x7e]+$/.test(uri)) {
    throw new Error("commerce URI must be printable ASCII without whitespace");
  }
  var kind;
  var query;
  if (uri.indexOf("mastercoin://pay?") === 0) {
    kind = "pay";
    query = uri.slice("mastercoin://pay?".length);
  } else if (uri.indexOf("mastercoin://escrow?") === 0) {
    kind = "escrow";
    query = uri.slice("mastercoin://escrow?".length);
  } else {
    throw new Error("URI must start with mastercoin://pay? or mastercoin://escrow?");
  }
  var csIdx = uri.lastIndexOf("&cs=");
  if (csIdx < 0) { throw new Error("missing trailing &cs= checksum"); }
  var withoutCs = uri.slice(0, csIdx);
  var csHex = uri.slice(csIdx + 4);
  if (!/^[0-9a-f]{8}$/.test(csHex)) { throw new Error("invalid cs hex"); }
  if (commerceLinkChecksum(withoutCs) !== csHex) {
    throw new Error("commerce URI checksum mismatch");
  }
  var ranks = { pk: 0, asset: 1, amt: 2, net: 3, rails: 4, exp: 5, onion: 6, memo: 7, arb: 8, to: 9, fee: 10, sig: 11, cs: 12 };
  var pairs = query.split("&");
  var lastRank = -1;
  var seen = Object.create(null);
  for (var i = 0; i < pairs.length; i++) {
    var eq = pairs[i].indexOf("=");
    if (eq <= 0) { throw new Error("malformed query parameter"); }
    var k = pairs[i].slice(0, eq);
    var v = pairs[i].slice(eq + 1);
    if (!v || v.indexOf("=") >= 0) { throw new Error("malformed value in param " + k); }
    if (seen[k]) { throw new Error("duplicate param " + k); }
    if (!(k in ranks)) { throw new Error("unknown param " + k); }
    if (ranks[k] <= lastRank) { throw new Error("params out of canonical order"); }
    seen[k] = v;
    lastRank = ranks[k];
  }
  if (!seen.pk || !seen.asset || !seen.amt || !seen.net || !seen.rails || !seen.exp || !seen.cs) {
    throw new Error("missing required commerce URI parameters");
  }
  return { ok: true, kind: kind, signed: Boolean(seen.sig), checksum: csHex, params: seen };
}

// ---------------------------------------------------------------------------
// Zero-Dependency ISO/IEC 18004 QR Code Generator (Byte Mode, Level M, V1..V22)
// Ported directly from rust/crates/mastercoin-escrow/src/commerce_link.rs
// ---------------------------------------------------------------------------

var QR_MAX_VERSION_M = 22;
var QR_QUIET_ZONE = 4;
var QR_EC_PER_BLOCK_M = [
  10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28
];
var QR_NUM_BLOCKS_M = [
  1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17
];

function qrRawDataCodewords(v) {
  var result = (16 * v + 128) * v + 64;
  if (v >= 2) {
    var numAlign = Math.floor(v / 7) + 2;
    result -= (25 * numAlign - 10) * numAlign - 55;
    if (v >= 7) { result -= 36; }
  }
  return Math.floor(result / 8);
}

function qrAlignmentPositions(v) {
  if (v === 1) { return []; }
  var num = Math.floor(v / 7) + 2;
  var step = v === 32 ? 26 : Math.floor((v * 4 + num * 2 + 1) / (num * 2 - 2)) * 2;
  var size = 17 + 4 * v;
  var result = new Array(num);
  result[0] = 6;
  var pos = size - 7;
  for (var i = num - 1; i >= 1; i--) {
    result[i] = pos;
    pos -= step;
  }
  return result;
}

function qrSpecM(version) {
  var idx = version - 1;
  var ecPerBlock = QR_EC_PER_BLOCK_M[idx];
  var numBlocks = QR_NUM_BLOCKS_M[idx];
  var rawCw = qrRawDataCodewords(version);
  var dataCw = rawCw - ecPerBlock * numBlocks;
  var shortBlockTotal = Math.floor(rawCw / numBlocks);
  var numShort = numBlocks - (rawCw % numBlocks);
  var numLong = numBlocks - numShort;
  return {
    version: version,
    size: 17 + 4 * version,
    dataCw: dataCw,
    ecPerBlock: ecPerBlock,
    blocks: [
      numShort,
      shortBlockTotal - ecPerBlock,
      numLong,
      numLong === 0 ? 0 : shortBlockTotal + 1 - ecPerBlock
    ],
    align: qrAlignmentPositions(version)
  };
}

function qrByteCapacityM(spec) {
  var countBits = spec.version <= 9 ? 8 : 16;
  return Math.floor((spec.dataCw * 8 - 4 - countBits) / 8);
}

function gf256Mul(a, b) {
  var res = 0;
  var x = a & 0xff;
  var y = b & 0xff;
  for (var i = 0; i < 8; i++) {
    if ((y & 1) !== 0) { res ^= x; }
    var hi = (x & 0x80) !== 0;
    x = (x << 1) & 0xff;
    if (hi) { x ^= 0x1d; }
    y >>= 1;
  }
  return res;
}

function rsGeneratorPoly(degree) {
  var poly = [1];
  var root = 1;
  for (var d = 0; d < degree; d++) {
    var next = new Array(poly.length + 1).fill(0);
    for (var i = 0; i < poly.length; i++) {
      next[i] ^= poly[i];
      next[i + 1] ^= gf256Mul(poly[i], root);
    }
    poly = next;
    root = gf256Mul(root, 2);
  }
  return poly;
}

function rsComputeEc(data, ecLen) {
  var gen = rsGeneratorPoly(ecLen);
  var rem = new Array(ecLen).fill(0);
  for (var j = 0; j < data.length; j++) {
    var factor = data[j] ^ rem[0];
    rem.shift();
    rem.push(0);
    for (var i = 0; i < ecLen; i++) {
      rem[i] ^= gf256Mul(gen[i + 1], factor);
    }
  }
  return rem;
}

function qrFormatBitsLevelM(mask) {
  var data = (0 << 3) | (mask & 0x07); // Level M = 00
  var rem = data << 10;
  for (var i = 4; i >= 0; i--) {
    if ((rem & (1 << (i + 10))) !== 0) { rem ^= 0x537 << i; }
  }
  return ((data << 10) | rem) ^ 0x5412;
}

function qrVersionBits(version) {
  var rem = version << 12;
  for (var i = 5; i >= 0; i--) {
    if ((rem & (1 << (i + 12))) !== 0) { rem ^= 0x1f25 << i; }
  }
  return (version << 12) | rem;
}

function qrPenalty(g, n) {
  var pen = 0;
  for (var y = 0; y < n; y++) {
    var run = 1;
    for (var x = 1; x < n; x++) {
      if (g[y * n + x] === g[y * n + x - 1]) { run++; }
      else { if (run >= 5) { pen += 3 + (run - 5); } run = 1; }
    }
    if (run >= 5) { pen += 3 + (run - 5); }
  }
  for (var x2 = 0; x2 < n; x2++) {
    var run2 = 1;
    for (var y2 = 1; y2 < n; y2++) {
      if (g[y2 * n + x2] === g[(y2 - 1) * n + x2]) { run2++; }
      else { if (run2 >= 5) { pen += 3 + (run2 - 5); } run2 = 1; }
    }
    if (run2 >= 5) { pen += 3 + (run2 - 5); }
  }
  for (var y3 = 0; y3 < n - 1; y3++) {
    for (var x3 = 0; x3 < n - 1; x3++) {
      var c = g[y3 * n + x3];
      if (c === g[y3 * n + x3 + 1] && c === g[(y3 + 1) * n + x3] && c === g[(y3 + 1) * n + x3 + 1]) {
        pen += 3;
      }
    }
  }
  var dark = 0;
  for (var idx = 0; idx < g.length; idx++) { if (g[idx]) { dark++; } }
  var pct = Math.floor((dark * 100) / (n * n));
  pen += Math.floor(Math.abs(pct - 50) / 5) * 10;
  return pen;
}

function encodeQrByteM(payload) {
  var bytes = payload instanceof Uint8Array ? payload : utf8ToBytes(payload);
  var spec = null;
  for (var v = 1; v <= QR_MAX_VERSION_M; v++) {
    var cand = qrSpecM(v);
    if (bytes.length <= qrByteCapacityM(cand)) { spec = cand; break; }
  }
  if (!spec) {
    throw new Error("payload of " + bytes.length + " bytes exceeds QR V22-M capacity");
  }

  var bits = [];
  function pushBits(val, len) {
    for (var i = len - 1; i >= 0; i--) { bits.push(((val >>> i) & 1) !== 0); }
  }
  pushBits(0x4, 4); // Mode 0100 = Byte
  pushBits(bytes.length, spec.version <= 9 ? 8 : 16);
  for (var bi = 0; bi < bytes.length; bi++) { pushBits(bytes[bi], 8); }
  var maxBits = spec.dataCw * 8;
  pushBits(0, Math.min(4, maxBits - bits.length));
  while (bits.length % 8 !== 0) { bits.push(false); }
  var dataBytes = [];
  for (var off = 0; off < bits.length; off += 8) {
    var byteVal = 0;
    for (var b = 0; b < 8; b++) { byteVal = (byteVal << 1) | (bits[off + b] ? 1 : 0); }
    dataBytes.push(byteVal);
  }
  var padCycle = [0xec, 0x11];
  var pi = 0;
  while (dataBytes.length < spec.dataCw) { dataBytes.push(padCycle[pi % 2]); pi++; }

  var g1n = spec.blocks[0], g1len = spec.blocks[1], g2n = spec.blocks[2], g2len = spec.blocks[3];
  var dataBlocks = [], ecBlocks = [], cursor = 0;
  for (var gi = 0; gi < g1n; gi++) {
    var blk1 = dataBytes.slice(cursor, cursor + g1len);
    cursor += g1len;
    ecBlocks.push(rsComputeEc(blk1, spec.ecPerBlock));
    dataBlocks.push(blk1);
  }
  for (var gj = 0; gj < g2n; gj++) {
    var blk2 = dataBytes.slice(cursor, cursor + g2len);
    cursor += g2len;
    ecBlocks.push(rsComputeEc(blk2, spec.ecPerBlock));
    dataBlocks.push(blk2);
  }
  var maxDlen = Math.max(g1len, g2len);
  var codewords = [];
  for (var ci = 0; ci < maxDlen; ci++) {
    for (var bk = 0; bk < dataBlocks.length; bk++) {
      if (ci < dataBlocks[bk].length) { codewords.push(dataBlocks[bk][ci]); }
    }
  }
  for (var ei = 0; ei < spec.ecPerBlock; ei++) {
    for (var ek = 0; ek < ecBlocks.length; ek++) { codewords.push(ecBlocks[ek][ei]); }
  }

  var n = spec.size;
  var base = new Array(n * n).fill(false);
  var isFn = new Array(n * n).fill(false);
  function setFn(x, y, dark) { base[y * n + x] = dark; isFn[y * n + x] = true; }

  var finders = [[0, 0], [n - 7, 0], [0, n - 7]];
  for (var fi = 0; fi < finders.length; fi++) {
    var fx = finders[fi][0], fy = finders[fi][1];
    for (var dy = -1; dy <= 7; dy++) {
      for (var dx = -1; dx <= 7; dx++) {
        var x = fx + dx, y = fy + dy;
        if (x < 0 || y < 0 || x >= n || y >= n) { continue; }
        var dist = Math.max(Math.abs(dx - 3), Math.abs(dy - 3));
        setFn(x, y, dist !== 2 && dist !== 4);
      }
    }
  }
  for (var ti = 8; ti < n - 8; ti++) {
    var tdark = (ti % 2) === 0;
    setFn(ti, 6, tdark);
    setFn(6, ti, tdark);
  }
  for (var ayi = 0; ayi < spec.align.length; ayi++) {
    for (var axi = 0; axi < spec.align.length; axi++) {
      var ax = spec.align[axi], ay = spec.align[ayi];
      if ((ax <= 8 && ay <= 8) || (ax >= n - 9 && ay <= 8) || (ax <= 8 && ay >= n - 9)) { continue; }
      for (var ady = -2; ady <= 2; ady++) {
        for (var adx = -2; adx <= 2; adx++) {
          setFn(ax + adx, ay + ady, Math.max(Math.abs(adx), Math.abs(ady)) !== 1);
        }
      }
    }
  }
  for (var ri = 0; ri < 9; ri++) {
    if (ri !== 6) { setFn(8, ri, false); setFn(ri, 8, false); }
  }
  for (var rj = 0; rj < 8; rj++) {
    setFn(n - 1 - rj, 8, false);
    setFn(8, n - 1 - rj, false);
  }
  setFn(8, n - 8, true); // fixed dark module
  if (spec.version >= 7) {
    var vbits = qrVersionBits(spec.version);
    for (var vi = 0; vi < 18; vi++) {
      var vdark = ((vbits >>> vi) & 1) !== 0;
      var va = n - 11 + (vi % 3);
      var vb = Math.floor(vi / 3);
      setFn(va, vb, vdark);
      setFn(vb, va, vdark);
    }
  }

  var rawBits = [];
  for (var wi = 0; wi < codewords.length; wi++) {
    for (var wb = 7; wb >= 0; wb--) { rawBits.push(((codewords[wi] >>> wb) & 1) !== 0); }
  }
  var bitIdx = 0, upward = true, col = n - 1;
  while (col > 0) {
    if (col === 6) { col--; }
    for (var step = 0; step < n; step++) {
      var row = upward ? (n - 1 - step) : step;
      for (var dcol = 0; dcol < 2; dcol++) {
        var cx = col - dcol;
        if (!isFn[row * n + cx]) {
          base[row * n + cx] = bitIdx < rawBits.length ? rawBits[bitIdx] : false;
          bitIdx++;
        }
      }
    }
    upward = !upward;
    col -= 2;
  }

  var bestMask = 0, bestPenalty = Infinity, bestGrid = base;
  for (var mask = 0; mask < 8; mask++) {
    var g = base.slice();
    for (var my = 0; my < n; my++) {
      for (var mx = 0; mx < n; mx++) {
        if (!isFn[my * n + mx]) {
          var inv = false;
          if (mask === 0) { inv = ((mx + my) % 2) === 0; }
          else if (mask === 1) { inv = (my % 2) === 0; }
          else if (mask === 2) { inv = (mx % 3) === 0; }
          else if (mask === 3) { inv = ((mx + my) % 3) === 0; }
          else if (mask === 4) { inv = ((Math.floor(my / 2) + Math.floor(mx / 3)) % 2) === 0; }
          else if (mask === 5) { inv = ((mx * my) % 2 + (mx * my) % 3) === 0; }
          else if (mask === 6) { inv = (((mx * my) % 2 + (mx * my) % 3) % 2) === 0; }
          else { inv = ((((mx + my) % 2) + ((mx * my) % 3)) % 2) === 0; }
          if (inv) { g[my * n + mx] = !g[my * n + mx]; }
        }
      }
    }
    var fbits = qrFormatBitsLevelM(mask);
    for (var f1 = 0; f1 < 6; f1++) { g[f1 * n + 8] = ((fbits >>> f1) & 1) !== 0; }
    g[7 * n + 8] = ((fbits >>> 6) & 1) !== 0;
    g[8 * n + 8] = ((fbits >>> 7) & 1) !== 0;
    g[8 * n + 7] = ((fbits >>> 8) & 1) !== 0;
    for (var f2 = 9; f2 < 15; f2++) { g[8 * n + (14 - f2)] = ((fbits >>> f2) & 1) !== 0; }
    for (var f3 = 0; f3 < 8; f3++) { g[8 * n + (n - 1 - f3)] = ((fbits >>> f3) & 1) !== 0; }
    for (var f4 = 8; f4 < 15; f4++) { g[(n - 15 + f4) * n + 8] = ((fbits >>> f4) & 1) !== 0; }

    var pen = qrPenalty(g, n);
    if (pen < bestPenalty) { bestPenalty = pen; bestMask = mask; bestGrid = g; }
  }

  var modules = [];
  for (var gy = 0; gy < n; gy++) {
    modules.push(bestGrid.slice(gy * n, (gy + 1) * n));
  }
  return { version: spec.version, size: n, mask: bestMask, quietZone: QR_QUIET_ZONE, modules: modules };
}

function qrCells(payload) {
  return encodeQrByteM(payload).modules;
}

function renderQrSvgString(payload, modulePx) {
  var qr = encodeQrByteM(payload);
  var m = Math.max(1, Number(modulePx) || 4);
  var q = qr.quietZone;
  var dim = (qr.size + 2 * q) * m;
  var parts = [
    "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 " + dim + " " + dim + "\" width=\"" + dim + "\" height=\"" + dim + "\" shape-rendering=\"crispEdges\">",
    "<rect width=\"100%\" height=\"100%\" fill=\"#ffffff\"/>"
  ];
  for (var y = 0; y < qr.size; y++) {
    for (var x = 0; x < qr.size; x++) {
      if (qr.modules[y][x]) {
        parts.push("<rect x=\"" + ((x + q) * m) + "\" y=\"" + ((y + q) * m) + "\" width=\"" + m + "\" height=\"" + m + "\" fill=\"#000000\"/>");
      }
    }
  }
  parts.push("</svg>");
  return parts.join("");
}

function el(tag, text) { var n = document.createElement(tag); if (text != null) { n.textContent = String(text); } return n; }
function api(path, opts) { return fetch(path, opts).then(function (r) {
  return r.json().catch(function () { return {}; }).then(function (j) { return { status: r.status, body: j }; });
}); }

function renderListings(listings, blind) {
  var list = document.getElementById("listing-list");
  list.replaceChildren();
  listings.forEach(function (item) {
    var li = el("li");
    li.appendChild(el("strong", item.title));
    li.appendChild(el("div", "Price: " + formatAtomic(BigInt(item.price_atomic)) + " · Status: " + item.status));
    li.appendChild(el("div", "Seller: " + (blind ? "Anonymous (blind review)" : item.seller)));
    li.appendChild(el("div", "Trust score: " + (item.trust_score != null ? item.trust_score : (item.seller_trust || 0)) + " · ID: " + item.id));
    if (item.auction_ends_at) { li.appendChild(el("div", "Auction ends: " + item.auction_ends_at + " (anti-snipe +300s in final 300s)")); }
    list.appendChild(li);
  });
  if (!listings.length) { list.appendChild(el("li", "No listings found.")); }
}

function renderQr(payload, labelText) {
  var host = document.getElementById("pos-qr");
  host.replaceChildren();
  var qr = encodeQrByteM(payload);
  var q = qr.quietZone;
  var totalModules = qr.size + 2 * q;
  var px = Math.max(220, totalModules * 4);
  var svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("width", String(px));
  svg.setAttribute("height", String(px));
  svg.setAttribute("viewBox", "0 0 " + totalModules + " " + totalModules);
  svg.setAttribute("shape-rendering", "crispEdges");
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", "POS payment QR (ISO/IEC 18004 V" + qr.version + "-M)");
  var bg = document.createElementNS("http://www.w3.org/2000/svg", "rect");
  bg.setAttribute("x", "0"); bg.setAttribute("y", "0");
  bg.setAttribute("width", String(totalModules)); bg.setAttribute("height", String(totalModules));
  bg.setAttribute("fill", "#ffffff");
  svg.appendChild(bg);
  qr.modules.forEach(function (row, y) { row.forEach(function (on, x) {
    if (!on) { return; }
    var rect = document.createElementNS("http://www.w3.org/2000/svg", "rect");
    rect.setAttribute("x", String(x + q)); rect.setAttribute("y", String(y + q));
    rect.setAttribute("width", "1"); rect.setAttribute("height", "1");
    rect.setAttribute("fill", "#000000"); svg.appendChild(rect);
  }); });
  host.appendChild(svg);
  if (labelText) { host.appendChild(el("div", labelText)); }
  host.appendChild(el("div", payload));
}

function init() {
  var verifiedTrades = 0;
  document.getElementById("trust-strip").textContent = trustStripText(verifiedTrades);
  document.getElementById("search-form").addEventListener("submit", function (ev) {
    ev.preventDefault();
    var q = document.getElementById("search-query").value;
    var cat = document.getElementById("search-category").value;
    var blind = document.getElementById("blind-toggle").checked;
    api("/api/v1/search", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ query: q, category: cat || null }) })
      .then(function (r) { renderListings(r.body.results || [], blind); });
  });
  document.getElementById("listing-form").addEventListener("submit", function (ev) {
    ev.preventDefault();
    var msg = document.getElementById("listing-msg");
    try {
      var payload = { seller: document.getElementById("listing-seller").value,
        title: document.getElementById("listing-title").value,
        price_atomic: parseAtomic(document.getElementById("listing-price").value).toString(),
        category: document.getElementById("listing-category").value };
      var end = document.getElementById("listing-auction-end").value.trim();
      if (end) { payload.auction_ends_at = end; }
      api("/api/v1/listings", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) })
        .then(function (r) { msg.textContent = r.status === 201 ? "Published: " + r.body.listing.id : "Error: " + (r.body.error || r.status); });
    } catch (e) { msg.textContent = "Error: " + e.message; }
  });
  document.getElementById("bid-form").addEventListener("submit", function (ev) {
    ev.preventDefault();
    var msg = document.getElementById("bid-msg");
    try {
      var payload = { listing_id: document.getElementById("bid-listing").value,
        bidder: document.getElementById("bid-bidder").value,
        amount_atomic: parseAtomic(document.getElementById("bid-amount").value).toString() };
      api("/api/v1/auctions/bid", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) })
        .then(function (r) { msg.textContent = r.status === 200
          ? "Bid accepted. Ends: " + r.body.listing.auction_ends_at + (r.body.listing.extended ? " (extended +300s)" : "")
          : "Error: " + (r.body.error || r.status); });
    } catch (e) { msg.textContent = "Error: " + e.message; }
  });
  document.getElementById("checkout-form").addEventListener("submit", function (ev) {
    ev.preventDefault();
    var out = document.getElementById("checkout-out");
    try {
      var mode = document.querySelector("input[name='mode']:checked").value;
      var s = checkoutSummary(document.getElementById("checkout-amount").value, mode);
      out.replaceChildren(
        el("div", s.modeLabel + " · Subtotal " + s.subtotal + " · Fee " + s.fee + " · Total " + s.total),
        el("div", s.gasLabel + " · Undo window: " + s.undoWindowMinutes + "m Undo Window (preview only; settle in wallet)")
      );
    } catch (e) { out.textContent = "Error: " + e.message; }
  });
  document.getElementById("order-form").addEventListener("submit", function (ev) {
    ev.preventDefault();
    var preview = document.getElementById("order-memo-preview");
    var receiptOut = document.getElementById("receipt-json");
    try {
      var memo = document.getElementById("order-memo").value;
      var orderSellerEl = document.getElementById("order-seller");
      var sellerVal = (orderSellerEl && orderSellerEl.value.trim()) || document.getElementById("listing-seller").value.trim();
      // E2EE preview is local-only: the memo is shown on-device and never sent to the node.
      preview.textContent = "E2EE order-memo preview (on-device only): " + memo;
      var receipt = buildReceipt(
        { seller: sellerVal, amount: document.getElementById("checkout-amount").value, memo: memo },
        { seller: document.getElementById("disc-seller").checked,
          amount: document.getElementById("disc-amount").checked,
          memo: document.getElementById("disc-memo").checked }
      );
      receiptOut.textContent = JSON.stringify(receipt, null, 2);
    } catch (e) {
      receiptOut.textContent = "Error: " + e.message;
    }
  });
  document.getElementById("passport-export").addEventListener("click", function () {
    var msg = document.getElementById("passport-msg");
    try {
      var p = createPassport(document.getElementById("passport-name").value, document.getElementById("listing-seller").value);
      document.getElementById("passport-json").value = JSON.stringify(p, null, 2);
      msg.textContent = "Exported storefront: " + p.name;
    } catch (e) { msg.textContent = "Export error: " + e.message; }
  });
  document.getElementById("passport-import").addEventListener("click", function () {
    var msg = document.getElementById("passport-msg");
    try {
      var parsed = JSON.parse(document.getElementById("passport-json").value);
      var p = validatePassport(parsed);
      document.getElementById("passport-name").value = p.name;
      if (p.seller) { document.getElementById("listing-seller").value = p.seller; }
      msg.textContent = "Imported storefront: " + p.name;
    } catch (e) { msg.textContent = "Import error: " + e.message; }
  });
  document.getElementById("pos-form").addEventListener("submit", function (ev) {
    ev.preventDefault();
    var out = document.getElementById("pos-split");
    try {
      var total = parseAtomic(document.getElementById("pos-total").value);
      var sellerBps = Number(document.getElementById("pos-seller-bps").value);
      var feeBps = Number(document.getElementById("pos-fee-bps").value);
      var parts = splitPayout(total, [{ id: "seller", bps: sellerBps }, { id: "fee", bps: feeBps }]);
      var link = buildCommerceLinkUri({
        kind: "pay",
        pk: document.getElementById("pos-seller-pk").value,
        asset: document.getElementById("pos-asset").value,
        amt: total,
        net: document.getElementById("pos-network").value,
        rails: document.getElementById("pos-rails").value,
        exp: Math.floor(Date.now() / 1000) + 3600,
        sig: document.getElementById("pos-sig").value
      });
      renderQr(link.uri, link.label);
      out.textContent = "Split: seller " + formatAtomic(parts[0]) + " · fee " + formatAtomic(parts[1]) + " · total " + formatAtomic(total);
    } catch (e) { out.textContent = "Error: " + e.message; }
  });
  api("/api/v1/search", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ query: "" }) })
    .then(function (r) { renderListings(r.body.results || [], false); }).catch(function () {});
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") { document.addEventListener("DOMContentLoaded", init); } else { init(); }
}
if (typeof module !== "undefined" && module.exports) {
  module.exports = {
    ATOMIC_PER_COIN: ATOMIC_PER_COIN,
    MIN_ATOMIC: MIN_ATOMIC,
    MAX_ATOMIC: MAX_ATOMIC,
    parseAtomic: parseAtomic,
    formatAtomic: formatAtomic,
    feeAtomic: feeAtomic,
    checkoutSummary: checkoutSummary,
    splitPayout: splitPayout,
    trustTier: trustTier,
    trustStripText: trustStripText,
    buildReceipt: buildReceipt,
    createPassport: createPassport,
    validatePassport: validatePassport,
    sha256Bytes: sha256Bytes,
    bytesToHex: bytesToHex,
    commerceLinkChecksum: commerceLinkChecksum,
    buildCommerceLinkUri: buildCommerceLinkUri,
    verifyCommerceLinkChecksum: verifyCommerceLinkChecksum,
    encodeQrByteM: encodeQrByteM,
    qrCells: qrCells,
    renderQrSvgString: renderQrSvgString
  };
}
