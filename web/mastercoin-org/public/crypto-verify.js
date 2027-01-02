/* Zero-dependency browser & Node RFC 4880 Ed25519 + OpenTimestamps v1 verifier.
 * Strict CSP safe: zero external requests, zero eval, zero DOM mutations.
 * Exposes globalThis.MastercoinCryptoVerify (and module.exports in CommonJS).
 */
(function (root) {
  "use strict";

  // --- Byte & encoding helpers ---

  var HEX_CHARS = "0123456789abcdef";

  function toHex(bytes) {
    var out = "";
    for (var i = 0; i < bytes.length; i++) {
      var v = bytes[i];
      out += HEX_CHARS[(v >> 4) & 0x0f] + HEX_CHARS[v & 0x0f];
    }
    return out;
  }

  function fromHex(hex) {
    if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
      throw new Error("Invalid hex string");
    }
    var out = new Uint8Array(hex.length / 2);
    for (var i = 0; i < out.length; i++) {
      out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  function reverseBytes(bytes) {
    var out = new Uint8Array(bytes.length);
    for (var i = 0; i < bytes.length; i++) {
      out[i] = bytes[bytes.length - 1 - i];
    }
    return out;
  }

  function reverseHex(hex) {
    var out = "";
    for (var i = hex.length - 2; i >= 0; i -= 2) {
      out += hex.slice(i, i + 2);
    }
    return out;
  }

  function concatBytes() {
    var total = 0;
    for (var i = 0; i < arguments.length; i++) total += arguments[i].length;
    var out = new Uint8Array(total);
    var offset = 0;
    for (var j = 0; j < arguments.length; j++) {
      out.set(arguments[j], offset);
      offset += arguments[j].length;
    }
    return out;
  }

  function equalBytes(a, b) {
    if (!a || !b || a.length !== b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
    return diff === 0;
  }

  function decodeUtf8(bytes) {
    if (typeof TextDecoder !== "undefined") {
      return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
    }
    var s = "";
    for (var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return s;
  }

  function encodeUtf8(str) {
    if (typeof TextEncoder !== "undefined") {
      return new TextEncoder().encode(str);
    }
    var out = [];
    for (var i = 0; i < str.length; i++) {
      var c = str.charCodeAt(i);
      if (c < 0x80) out.push(c);
      else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
      else out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
    }
    return new Uint8Array(out);
  }

  function u16be(n) {
    return new Uint8Array([(n >> 8) & 0xff, n & 0xff]);
  }

  function u32be(n) {
    return new Uint8Array([(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]);
  }

  function readU16be(bytes, pos) {
    return (bytes[pos] << 8) | bytes[pos + 1];
  }

  function readU32be(bytes, pos) {
    return ((bytes[pos] << 24) | (bytes[pos + 1] << 16) | (bytes[pos + 2] << 8) | bytes[pos + 3]) >>> 0;
  }

  function formatFingerprint(fprHex) {
    var up = String(fprHex || "").toUpperCase();
    var groups = [];
    for (var i = 0; i < up.length; i += 4) groups.push(up.slice(i, i + 4));
    if (groups.length === 10) {
      return groups.slice(0, 5).join(" ") + "  " + groups.slice(5).join(" ");
    }
    return groups.join(" ");
  }

  function shortHex(hex, head, tail) {
    var h = head || 8;
    var t = tail || 8;
    if (!hex || hex.length <= h + t + 3) return hex || "";
    return hex.slice(0, h) + "…" + hex.slice(hex.length - t);
  }

  function formatUtcTimestamp(unixSec) {
    if (!unixSec && unixSec !== 0) return "";
    var d = new Date(unixSec * 1000);
    return d.toISOString().replace("T", " ").replace(/\.\d{3}Z$/, " UTC");
  }

  var B64_LOOKUP = new Int16Array(128);
  B64_LOOKUP.fill(-1);
  var B64_ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  for (var bi = 0; bi < B64_ALPHA.length; bi++) {
    B64_LOOKUP[B64_ALPHA.charCodeAt(bi)] = bi;
  }

  function decodeBase64Strict(str) {
    var clean = str.replace(/\s+/g, "");
    if (clean.length === 0) return new Uint8Array(0);
    if (clean.length % 4 !== 0) throw new Error("Invalid base64 length");
    var pad = 0;
    if (clean.endsWith("==")) pad = 2;
    else if (clean.endsWith("=")) pad = 1;
    var outLen = (clean.length / 4) * 3 - pad;
    var out = new Uint8Array(outLen);
    var oi = 0;
    for (var i = 0; i < clean.length; i += 4) {
      var c0 = clean.charCodeAt(i);
      var c1 = clean.charCodeAt(i + 1);
      var c2 = clean.charCodeAt(i + 2);
      var c3 = clean.charCodeAt(i + 3);
      var v0 = c0 < 128 ? B64_LOOKUP[c0] : -1;
      var v1 = c1 < 128 ? B64_LOOKUP[c1] : -1;
      var isPad2 = c2 === 61;
      var isPad3 = c3 === 61;
      var v2 = isPad2 ? 0 : c2 < 128 ? B64_LOOKUP[c2] : -1;
      var v3 = isPad3 ? 0 : c3 < 128 ? B64_LOOKUP[c3] : -1;
      if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) throw new Error("Invalid base64 character");
      if ((isPad2 && !isPad3) || ((isPad2 || isPad3) && i + 4 < clean.length)) {
        throw new Error("Invalid base64 padding");
      }
      var triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
      if (oi < outLen) out[oi++] = (triple >> 16) & 0xff;
      if (oi < outLen) out[oi++] = (triple >> 8) & 0xff;
      if (oi < outLen) out[oi++] = triple & 0xff;
    }
    return out;
  }

  // --- Hash primitives (pure-JS SHA-1 & RIPEMD-160 + Web Crypto SHA-256/512) ---

  function rotl32(x, n) {
    return ((x << n) | (x >>> (32 - n))) >>> 0;
  }

  function sha1Bytes(input) {
    var bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
    var len = bytes.length;
    var bitLenHi = Math.floor((len * 8) / 0x100000000);
    var bitLenLo = (len * 8) >>> 0;
    var paddedLen = Math.ceil((len + 9) / 64) * 64;
    var buf = new Uint8Array(paddedLen);
    buf.set(bytes, 0);
    buf[len] = 0x80;
    buf[paddedLen - 8] = (bitLenHi >>> 24) & 0xff;
    buf[paddedLen - 7] = (bitLenHi >>> 16) & 0xff;
    buf[paddedLen - 6] = (bitLenHi >>> 8) & 0xff;
    buf[paddedLen - 5] = bitLenHi & 0xff;
    buf[paddedLen - 4] = (bitLenLo >>> 24) & 0xff;
    buf[paddedLen - 3] = (bitLenLo >>> 16) & 0xff;
    buf[paddedLen - 2] = (bitLenLo >>> 8) & 0xff;
    buf[paddedLen - 1] = bitLenLo & 0xff;

    var h0 = 0x67452301;
    var h1 = 0xefcdab89;
    var h2 = 0x98badcfe;
    var h3 = 0x10325476;
    var h4 = 0xc3d2e1f0;
    var w = new Uint32Array(80);

    for (var i = 0; i < paddedLen; i += 64) {
      for (var t = 0; t < 16; t++) w[t] = readU32be(buf, i + t * 4);
      for (var u = 16; u < 80; u++) {
        w[u] = rotl32(w[u - 3] ^ w[u - 8] ^ w[u - 14] ^ w[u - 16], 1);
      }
      var a = h0, b = h1, c = h2, d = h3, e = h4;
      for (var r = 0; r < 80; r++) {
        var f, k;
        if (r < 20) {
          f = (b & c) | (~b & d);
          k = 0x5a827999;
        } else if (r < 40) {
          f = b ^ c ^ d;
          k = 0x6ed9eba1;
        } else if (r < 60) {
          f = (b & c) | (b & d) | (c & d);
          k = 0x8f1bbcdc;
        } else {
          f = b ^ c ^ d;
          k = 0xca62c1d6;
        }
        var temp = (rotl32(a, 5) + f + e + k + w[r]) >>> 0;
        e = d;
        d = c;
        c = rotl32(b, 30);
        b = a;
        a = temp;
      }
      h0 = (h0 + a) >>> 0;
      h1 = (h1 + b) >>> 0;
      h2 = (h2 + c) >>> 0;
      h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0;
    }

    return concatBytes(u32be(h0), u32be(h1), u32be(h2), u32be(h3), u32be(h4));
  }

  var RIPEMD_R1 = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13
  ];
  var RIPEMD_R2 = [
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11
  ];
  var RIPEMD_S1 = [
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6
  ];
  var RIPEMD_S2 = [
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11
  ];
  var RIPEMD_K1 = [0x00000000, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e];
  var RIPEMD_K2 = [0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0x00000000];

  function ripemdF(j, x, y, z) {
    if (j < 16) return x ^ y ^ z;
    if (j < 32) return (x & y) | (~x & z);
    if (j < 48) return (x | ~y) ^ z;
    if (j < 64) return (x & z) | (y & ~z);
    return x ^ (y | ~z);
  }

  function ripemd160Bytes(input) {
    var bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
    var len = bytes.length;
    var bitLenLo = (len * 8) >>> 0;
    var bitLenHi = Math.floor((len * 8) / 0x100000000);
    var paddedLen = Math.ceil((len + 9) / 64) * 64;
    var buf = new Uint8Array(paddedLen);
    buf.set(bytes, 0);
    buf[len] = 0x80;
    var dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    dv.setUint32(paddedLen - 8, bitLenLo, true);
    dv.setUint32(paddedLen - 4, bitLenHi, true);

    var h0 = 0x67452301, h1 = 0xefcdab89, h2 = 0x98badcfe, h3 = 0x10325476, h4 = 0xc3d2e1f0;
    var x = new Uint32Array(16);

    for (var i = 0; i < paddedLen; i += 64) {
      for (var t = 0; t < 16; t++) x[t] = dv.getUint32(i + t * 4, true);
      var al = h0, bl = h1, cl = h2, dl = h3, el = h4;
      var ar = h0, br = h1, cr = h2, dr = h3, er = h4;
      for (var j = 0; j < 80; j++) {
        var round = (j / 16) | 0;
        var tl = (rotl32((al + ripemdF(j, bl, cl, dl) + x[RIPEMD_R1[j]] + RIPEMD_K1[round]) >>> 0, RIPEMD_S1[j]) + el) >>> 0;
        al = el; el = dl; dl = rotl32(cl, 10); cl = bl; bl = tl;
        var tr = (rotl32((ar + ripemdF(79 - j, br, cr, dr) + x[RIPEMD_R2[j]] + RIPEMD_K2[round]) >>> 0, RIPEMD_S2[j]) + er) >>> 0;
        ar = er; er = dr; dr = rotl32(cr, 10); cr = br; br = tr;
      }
      var tt = (h1 + cl + dr) >>> 0;
      h1 = (h2 + dl + er) >>> 0;
      h2 = (h3 + el + ar) >>> 0;
      h3 = (h4 + al + br) >>> 0;
      h4 = (h0 + bl + cr) >>> 0;
      h0 = tt;
    }

    var out = new Uint8Array(20);
    var odv = new DataView(out.buffer);
    odv.setUint32(0, h0, true);
    odv.setUint32(4, h1, true);
    odv.setUint32(8, h2, true);
    odv.setUint32(12, h3, true);
    odv.setUint32(16, h4, true);
    return out;
  }

  async function digestBytes(algo, bytes) {
    var subtle = root && root.crypto && root.crypto.subtle;
    if (subtle) {
      var buf = await subtle.digest(algo, bytes);
      return new Uint8Array(buf);
    }
    if (typeof require === "function") {
      var nodeAlgo = algo.toLowerCase().replace("-", "");
      var nodeCrypto = require("node:crypto");
      return new Uint8Array(nodeCrypto.createHash(nodeAlgo).update(bytes).digest());
    }
    throw new Error("Web Crypto subtle.digest unavailable for " + algo);
  }

  function sha256Bytes(bytes) {
    return digestBytes("SHA-256", bytes);
  }

  function sha512Bytes(bytes) {
    return digestBytes("SHA-512", bytes);
  }

  // --- RFC 4880 CRC-24 & ASCII armor ---

  function crc24(bytes) {
    var crc = 0xb704ce;
    for (var i = 0; i < bytes.length; i++) {
      crc ^= bytes[i] << 16;
      for (var j = 0; j < 8; j++) {
        crc <<= 1;
        if (crc & 0x1000000) crc ^= 0x1864cfb;
      }
    }
    return crc & 0xffffff;
  }

  function parseArmor(text, options) {
    var opts = options || {};
    var requireCrc = opts.requireCrc !== false;
    if (typeof text !== "string" || text.length === 0) {
      throw new Error("Empty PGP armor text");
    }
    var lines = text.replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n");
    var startIdx = -1;
    var armorType = "";
    for (var i = 0; i < lines.length; i++) {
      var m = /^-----BEGIN PGP ([A-Z0-9 ]+)-----$/.exec(lines[i].trim());
      if (m) {
        startIdx = i;
        armorType = m[1];
        break;
      }
    }
    if (startIdx < 0) throw new Error("Missing PGP BEGIN armor header");

    var endMarker = "-----END PGP " + armorType + "-----";
    var endIdx = -1;
    for (var j = startIdx + 1; j < lines.length; j++) {
      if (lines[j].trim() === endMarker) {
        endIdx = j;
        break;
      }
    }
    if (endIdx < 0) throw new Error("Missing or mismatched PGP END armor footer");

    var headers = {};
    var cursor = startIdx + 1;
    var sawHeaderLine = false;
    while (cursor < endIdx) {
      var trimmed = lines[cursor].trim();
      if (trimmed === "") {
        cursor++;
        break;
      }
      var colon = trimmed.indexOf(":");
      if (colon > 0 && /^[A-Za-z][A-Za-z0-9-]*$/.test(trimmed.slice(0, colon))) {
        sawHeaderLine = true;
        headers[trimmed.slice(0, colon)] = trimmed.slice(colon + 1).trim();
        cursor++;
      } else if (!sawHeaderLine) {
        // Tolerate missing blank line only if it immediately looks like base64? No, RFC 4880 requires blank line.
        throw new Error("Malformed PGP armor header line");
      } else {
        throw new Error("Missing blank line after PGP armor headers");
      }
    }

    var b64Lines = [];
    var crcLine = null;
    for (var k = cursor; k < endIdx; k++) {
      var line = lines[k].trim();
      if (line === "") continue;
      if (line.charAt(0) === "=") {
        if (crcLine !== null) throw new Error("Duplicate CRC-24 line in PGP armor");
        crcLine = line.slice(1);
        for (var t = k + 1; t < endIdx; t++) {
          if (lines[t].trim() !== "") throw new Error("Unexpected data after CRC-24 line");
        }
        break;
      }
      b64Lines.push(line);
    }

    if (b64Lines.length === 0) throw new Error("Empty PGP armor payload");
    var data = decodeBase64Strict(b64Lines.join(""));

    var crcOk = null;
    var computedCrc = crc24(data);
    var declaredCrc = null;
    if (crcLine !== null) {
      if (crcLine.length !== 4) throw new Error("Malformed CRC-24 checksum length");
      var crcBytes = decodeBase64Strict(crcLine);
      if (crcBytes.length !== 3) throw new Error("Malformed CRC-24 checksum bytes");
      declaredCrc = (crcBytes[0] << 16) | (crcBytes[1] << 8) | crcBytes[2];
      crcOk = declaredCrc === computedCrc;
      if (!crcOk) {
        throw new Error(
          "PGP CRC-24 mismatch (declared 0x" +
            declaredCrc.toString(16).padStart(6, "0") +
            ", computed 0x" +
            computedCrc.toString(16).padStart(6, "0") +
            ")"
        );
      }
    } else if (requireCrc) {
      throw new Error("Missing required RFC 4880 CRC-24 checksum");
    }

    return {
      type: armorType,
      headers: headers,
      data: data,
      crcOk: crcOk,
      crc: computedCrc
    };
  }

  // --- RFC 4880 Packet parser ---

  function parsePackets(bytes) {
    if (!(bytes instanceof Uint8Array)) bytes = new Uint8Array(bytes);
    var pos = 0;
    var packets = [];

    while (pos < bytes.length) {
      var hdr = bytes[pos++];
      if ((hdr & 0x80) === 0) throw new Error("Invalid OpenPGP packet tag byte");
      var tag;
      var body;
      var isNew = (hdr & 0x40) !== 0;

      if (isNew) {
        tag = hdr & 0x3f;
        if (pos >= bytes.length) throw new Error("Truncated new-format packet length");
        var b0 = bytes[pos++];
        if (b0 < 192) {
          if (pos + b0 > bytes.length) throw new Error("Truncated packet body");
          body = bytes.subarray(pos, pos + b0);
          pos += b0;
        } else if (b0 < 224) {
          if (pos >= bytes.length) throw new Error("Truncated 2-octet packet length");
          var b1 = bytes[pos++];
          var len2 = ((b0 - 192) << 8) + b1 + 192;
          if (pos + len2 > bytes.length) throw new Error("Truncated packet body");
          body = bytes.subarray(pos, pos + len2);
          pos += len2;
        } else if (b0 === 255) {
          if (pos + 4 > bytes.length) throw new Error("Truncated 5-octet packet length");
          var len5 = readU32be(bytes, pos);
          pos += 4;
          if (pos + len5 > bytes.length) throw new Error("Truncated packet body");
          body = bytes.subarray(pos, pos + len5);
          pos += len5;
        } else {
          // Partial body lengths (RFC 4880 4.2.2.4)
          var chunks = [];
          var partLen = 1 << (b0 & 0x1f);
          while (true) {
            if (pos + partLen > bytes.length) throw new Error("Truncated partial packet chunk");
            chunks.push(bytes.subarray(pos, pos + partLen));
            pos += partLen;
            if (pos >= bytes.length) throw new Error("Truncated partial packet continuation");
            var nb = bytes[pos++];
            if (nb < 192) {
              if (pos + nb > bytes.length) throw new Error("Truncated final partial packet chunk");
              chunks.push(bytes.subarray(pos, pos + nb));
              pos += nb;
              break;
            } else if (nb < 224) {
              if (pos >= bytes.length) throw new Error("Truncated partial 2-octet length");
              var nLen = ((nb - 192) << 8) + bytes[pos++] + 192;
              if (pos + nLen > bytes.length) throw new Error("Truncated final partial packet chunk");
              chunks.push(bytes.subarray(pos, pos + nLen));
              pos += nLen;
              break;
            } else if (nb === 255) {
              if (pos + 4 > bytes.length) throw new Error("Truncated partial 5-octet length");
              var nLen5 = readU32be(bytes, pos);
              pos += 4;
              if (pos + nLen5 > bytes.length) throw new Error("Truncated final partial packet chunk");
              chunks.push(bytes.subarray(pos, pos + nLen5));
              pos += nLen5;
              break;
            } else {
              partLen = 1 << (nb & 0x1f);
            }
          }
          body = concatBytes.apply(null, chunks);
        }
      } else {
        tag = (hdr >> 2) & 0x0f;
        var lt = hdr & 0x03;
        var length;
        if (lt === 0) {
          if (pos >= bytes.length) throw new Error("Truncated old-format 1-byte length");
          length = bytes[pos++];
        } else if (lt === 1) {
          if (pos + 2 > bytes.length) throw new Error("Truncated old-format 2-byte length");
          length = readU16be(bytes, pos);
          pos += 2;
        } else if (lt === 2) {
          if (pos + 4 > bytes.length) throw new Error("Truncated old-format 4-byte length");
          length = readU32be(bytes, pos);
          pos += 4;
        } else {
          length = bytes.length - pos;
        }
        if (pos + length > bytes.length) throw new Error("Truncated old-format packet body");
        body = bytes.subarray(pos, pos + length);
        pos += length;
      }

      packets.push({ tag: tag, body: body, format: isNew ? "new" : "old" });
    }
    return packets;
  }

  function readMpi(bytes, pos) {
    if (pos + 2 > bytes.length) throw new Error("Truncated MPI bit length");
    var bitLen = readU16be(bytes, pos);
    pos += 2;
    var byteLen = (bitLen + 7) >> 3;
    if (pos + byteLen > bytes.length) throw new Error("Truncated MPI value bytes");
    var raw = bytes.subarray(pos, pos + byteLen);
    if (bitLen > 0) {
      var expectedTopBit = (bitLen - 1) & 7;
      var topByte = raw[0];
      if ((topByte >> expectedTopBit) !== 1) {
        throw new Error("Non-canonical MPI bit length encoding");
      }
    }
    return { bitLen: bitLen, byteLen: byteLen, raw: raw, nextPos: pos + byteLen };
  }

  function padMpiTo32(mpi, label) {
    if (mpi.bitLen > 256 || mpi.raw.length > 32) {
      throw new Error("Oversized Ed25519 " + label + " MPI (" + mpi.raw.length + " bytes)");
    }
    var out = new Uint8Array(32);
    out.set(mpi.raw, 32 - mpi.raw.length);
    return out;
  }

  var ED25519_OID = new Uint8Array([0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01]);

  function computeV4Fingerprint(body) {
    var prefix = concatBytes(new Uint8Array([0x99]), u16be(body.length), body);
    return toHex(sha1Bytes(prefix)).toUpperCase();
  }

  function parsePublicKeyPacket(body, isSubkey) {
    if (body.length < 6) throw new Error("Truncated public key packet");
    var version = body[0];
    if (version !== 4) throw new Error("Unsupported OpenPGP public key version " + version);
    var createdUnix = readU32be(body, 1);
    var algo = body[5];
    var fingerprint = computeV4Fingerprint(body);
    var info = {
      version: version,
      isSubkey: !!isSubkey,
      createdUnix: createdUnix,
      createdIso: formatUtcTimestamp(createdUnix),
      algo: algo,
      fingerprint: fingerprint,
      fingerprintFormatted: formatFingerprint(fingerprint),
      keyId: fingerprint.slice(24),
      pubkeyBytes: null,
      userId: ""
    };
    if (algo === 22) {
      var pos = 6;
      if (pos >= body.length) throw new Error("Missing EdDSA OID length");
      var oidLen = body[pos++];
      if (oidLen === 0 || oidLen === 255 || pos + oidLen > body.length) {
        throw new Error("Invalid EdDSA OID length");
      }
      var oid = body.subarray(pos, pos + oidLen);
      pos += oidLen;
      if (!equalBytes(oid, ED25519_OID)) {
        throw new Error("Unsupported EdDSA curve OID (expected Ed25519)");
      }
      var mpi = readMpi(body, pos);
      if (mpi.nextPos !== body.length) {
        throw new Error("Trailing bytes after Ed25519 public key MPI");
      }
      if (mpi.raw.length !== 33 || mpi.raw[0] !== 0x40 || mpi.bitLen !== 263) {
        throw new Error("Invalid Ed25519 compressed public key MPI");
      }
      info.pubkeyBytes = new Uint8Array(mpi.raw.subarray(1));
    }
    return info;
  }

  function parsePublicKeys(armorText, options) {
    var armor = parseArmor(armorText, options);
    if (armor.type !== "PUBLIC KEY BLOCK") {
      throw new Error("Expected PGP PUBLIC KEY BLOCK armor, got " + armor.type);
    }
    var packets = parsePackets(armor.data);
    var keys = [];
    var currentPrimary = null;
    for (var i = 0; i < packets.length; i++) {
      var pkt = packets[i];
      if (pkt.tag === 6) {
        currentPrimary = parsePublicKeyPacket(pkt.body, false);
        keys.push(currentPrimary);
      } else if (pkt.tag === 14) {
        var sub = parsePublicKeyPacket(pkt.body, true);
        if (currentPrimary && currentPrimary.userId) sub.userId = currentPrimary.userId;
        keys.push(sub);
      } else if (pkt.tag === 13 && currentPrimary && !currentPrimary.userId) {
        currentPrimary.userId = decodeUtf8(pkt.body);
      }
    }
    if (keys.length === 0) throw new Error("No OpenPGP public key packets found");
    return keys;
  }

  function parseSubpackets(bytes) {
    var pos = 0;
    var out = {
      issuerFpr: null,
      issuerKeyId: null,
      createdUnix: null,
      signerUid: null
    };
    while (pos < bytes.length) {
      var b0 = bytes[pos++];
      var len;
      if (b0 < 192) {
        len = b0;
      } else if (b0 < 255) {
        if (pos >= bytes.length) throw new Error("Truncated 2-octet subpacket length");
        len = ((b0 - 192) << 8) + bytes[pos++] + 192;
      } else {
        if (pos + 4 > bytes.length) throw new Error("Truncated 5-octet subpacket length");
        len = readU32be(bytes, pos);
        pos += 4;
      }
      if (len === 0 || pos + len > bytes.length) throw new Error("Invalid subpacket length");
      var rawType = bytes[pos];
      var critical = (rawType & 0x80) !== 0;
      var type = rawType & 0x7f;
      var data = bytes.subarray(pos + 1, pos + len);
      pos += len;

      if (type === 2) {
        if (data.length !== 4) throw new Error("Invalid signature creation time subpacket");
        out.createdUnix = readU32be(data, 0);
      } else if (type === 16) {
        if (data.length !== 8) throw new Error("Invalid issuer key ID subpacket");
        out.issuerKeyId = toHex(data).toUpperCase();
      } else if (type === 28) {
        out.signerUid = decodeUtf8(data);
      } else if (type === 33) {
        if (data.length === 21 && data[0] === 4) {
          out.issuerFpr = toHex(data.subarray(1)).toUpperCase();
        } else if (critical) {
          throw new Error("Unsupported critical issuer fingerprint subpacket");
        }
      } else if (critical && type !== 20 && type !== 21 && type !== 22 && type !== 23 && type !== 27) {
        throw new Error("Unsupported critical signature subpacket type " + type);
      }
    }
    return out;
  }

  function parseDetachedSignature(armorText, options) {
    var armor = parseArmor(armorText, options);
    if (armor.type !== "SIGNATURE") {
      throw new Error("Expected PGP SIGNATURE armor, got " + armor.type);
    }
    var packets = parsePackets(armor.data);
    if (packets.length !== 1 || packets[0].tag !== 2) {
      throw new Error("Expected exactly one OpenPGP signature packet");
    }
    var body = packets[0].body;
    if (body.length < 10) throw new Error("Truncated signature packet");
    var version = body[0];
    if (version !== 4) throw new Error("Unsupported signature version " + version);
    var sigType = body[1];
    if (sigType !== 0x00 && sigType !== 0x01) {
      throw new Error("Unsupported detached signature type 0x" + sigType.toString(16));
    }
    var pkAlgo = body[2];
    if (pkAlgo !== 22) {
      throw new Error("Unsupported signature public key algorithm " + pkAlgo + " (expected EdDSA/22)");
    }
    var hashAlgo = body[3];
    if (hashAlgo !== 10 && hashAlgo !== 8) {
      throw new Error("Unsupported signature hash algorithm " + hashAlgo + " (expected SHA-512 or SHA-256)");
    }

    var hsubLen = readU16be(body, 4);
    if (6 + hsubLen + 2 > body.length) throw new Error("Truncated hashed subpackets");
    var hsubBytes = body.subarray(6, 6 + hsubLen);
    var hsub = parseSubpackets(hsubBytes);

    var usubPos = 6 + hsubLen;
    var usubLen = readU16be(body, usubPos);
    if (usubPos + 2 + usubLen + 2 > body.length) throw new Error("Truncated unhashed subpackets");
    var usubBytes = body.subarray(usubPos + 2, usubPos + 2 + usubLen);
    var usub = parseSubpackets(usubBytes);

    var hash2Pos = usubPos + 2 + usubLen;
    var hash2 = body.subarray(hash2Pos, hash2Pos + 2);
    var mpiPos = hash2Pos + 2;

    var rMpi = readMpi(body, mpiPos);
    var sMpi = readMpi(body, rMpi.nextPos);
    if (sMpi.nextPos !== body.length) {
      throw new Error("Trailing bytes after signature MPIs");
    }
    var r32 = padMpiTo32(rMpi, "R");
    var s32 = padMpiTo32(sMpi, "S");
    var sig64 = concatBytes(r32, s32);

    var issuerFpr = hsub.issuerFpr || usub.issuerFpr || null;
    var issuerKeyId = hsub.issuerKeyId || usub.issuerKeyId || (issuerFpr ? issuerFpr.slice(24) : null);

    return {
      version: version,
      sigType: sigType,
      sigTypeName: sigType === 0x00 ? "binary" : "canonical-text",
      pkAlgo: pkAlgo,
      hashAlgo: hashAlgo,
      hashAlgoName: hashAlgo === 10 ? "SHA-512" : "SHA-256",
      headerAndHashed: body.subarray(0, 6 + hsubLen),
      hash2: hash2,
      sig64: sig64,
      issuerFpr: issuerFpr,
      issuerKeyId: issuerKeyId,
      createdUnix: hsub.createdUnix,
      createdIso: formatUtcTimestamp(hsub.createdUnix),
      signerUid: hsub.signerUid || ""
    };
  }

  function canonicalizeTextBytes(bytes) {
    var out = [];
    for (var i = 0; i < bytes.length; i++) {
      var b = bytes[i];
      if (b === 0x0d) {
        out.push(0x0d, 0x0a);
        if (i + 1 < bytes.length && bytes[i + 1] === 0x0a) i++;
      } else if (b === 0x0a) {
        out.push(0x0d, 0x0a);
      } else {
        out.push(b);
      }
    }
    return new Uint8Array(out);
  }

  // --- Pure-JS RFC 8032 BigInt Ed25519 ---

  var ED_P = (1n << 255n) - 19n;
  var ED_L = (1n << 252n) + 27742317777372353535851937790883648493n;

  function modP(a) {
    var r = a % ED_P;
    return r >= 0n ? r : r + ED_P;
  }

  function modPow(base, exp, mod) {
    var result = 1n;
    var b = base % mod;
    if (b < 0n) b += mod;
    var e = exp;
    while (e > 0n) {
      if (e & 1n) result = (result * b) % mod;
      e >>= 1n;
      b = (b * b) % mod;
    }
    return result;
  }

  var ED_D = modP(-121665n * modPow(121666n, ED_P - 2n, ED_P));
  var ED_D2 = modP(2n * ED_D);
  var ED_SQRT_M1 = modPow(2n, (ED_P - 1n) >> 2n, ED_P);
  var ED_P_MINUS_5_DIV_8 = (ED_P - 5n) >> 3n;

  var ED_ZERO = { x: 0n, y: 1n, z: 1n, t: 0n };
  var ED_BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202n;
  var ED_BY = 46316835694926478169428394003475163141307993866256225615783033603165251855960n;
  var ED_BASE = { x: ED_BX, y: ED_BY, z: 1n, t: modP(ED_BX * ED_BY) };

  function pointAdd(p, q) {
    var a = modP((p.y - p.x) * (q.y - q.x));
    var b = modP((p.y + p.x) * (q.y + q.x));
    var c = modP(modP(p.t * ED_D2) * q.t);
    var d = modP(2n * p.z * q.z);
    var e = modP(b - a);
    var f = modP(d - c);
    var g = modP(d + c);
    var h = modP(b + a);
    return {
      x: modP(e * f),
      y: modP(g * h),
      z: modP(f * g),
      t: modP(e * h)
    };
  }

  function scalarMul(point, scalar) {
    var res = ED_ZERO;
    var addend = point;
    var k = scalar;
    while (k > 0n) {
      if (k & 1n) res = pointAdd(res, addend);
      addend = pointAdd(addend, addend);
      k >>= 1n;
    }
    return res;
  }

  function pointsEqual(p, q) {
    if (p.z === 0n || q.z === 0n) return false;
    return modP(p.x * q.z) === modP(q.x * p.z) && modP(p.y * q.z) === modP(q.y * p.z);
  }

  function leBytesToBigInt(bytes) {
    var r = 0n;
    for (var i = bytes.length - 1; i >= 0; i--) {
      r = (r << 8n) | BigInt(bytes[i]);
    }
    return r;
  }

  function decodePoint(bytes32) {
    if (!bytes32 || bytes32.length !== 32) return null;
    var copy = new Uint8Array(bytes32);
    var sign = (copy[31] >> 7) & 1;
    copy[31] &= 0x7f;
    var y = leBytesToBigInt(copy);
    if (y >= ED_P) return null;
    var y2 = modP(y * y);
    var u = modP(y2 - 1n);
    var v = modP(ED_D * y2 + 1n);
    var v3 = modP(modP(v * v) * v);
    var v7 = modP(modP(v3 * v3) * v);
    var x = modP(modP(u * v3) * modPow(modP(u * v7), ED_P_MINUS_5_DIV_8, ED_P));
    var vx2 = modP(v * modP(x * x));
    if (vx2 === u) {
      // ok
    } else if (vx2 === modP(-u)) {
      x = modP(x * ED_SQRT_M1);
    } else {
      return null;
    }
    if (x === 0n && sign === 1) return null;
    if (Number(x & 1n) !== sign) x = modP(-x);
    return { x: x, y: y, z: 1n, t: modP(x * y) };
  }

  async function ed25519Verify(sig64, msgBytes, pubkey32) {
    if (!(sig64 instanceof Uint8Array)) sig64 = new Uint8Array(sig64);
    if (!(msgBytes instanceof Uint8Array)) msgBytes = new Uint8Array(msgBytes);
    if (!(pubkey32 instanceof Uint8Array)) pubkey32 = new Uint8Array(pubkey32);
    if (sig64.length !== 64 || pubkey32.length !== 32) return false;

    var rBytes = sig64.subarray(0, 32);
    var sBytes = sig64.subarray(32, 64);
    var S = leBytesToBigInt(sBytes);
    if (S >= ED_L) return false;

    var A = decodePoint(pubkey32);
    var R = decodePoint(rBytes);
    if (!A || !R) return false;
    if (pointsEqual(scalarMul(A, 8n), ED_ZERO)) return false;

    var hBuf = await sha512Bytes(concatBytes(rBytes, pubkey32, msgBytes));
    var k = leBytesToBigInt(hBuf) % ED_L;
    var lhs = scalarMul(ED_BASE, S);
    var rhs = pointAdd(R, scalarMul(A, k));
    return pointsEqual(lhs, rhs);
  }

  // --- High-level detached OpenPGP verification ---

  async function verifyDetachedPgp(msgBytes, sigArmorText, pubkeyArmorText) {
    try {
      var msg = msgBytes instanceof Uint8Array ? msgBytes : new Uint8Array(msgBytes);
      var sig = parseDetachedSignature(sigArmorText);
      var keys = parsePublicKeys(pubkeyArmorText);
      var edKeys = keys.filter(function (k) { return k.algo === 22 && k.pubkeyBytes; });
      if (edKeys.length === 0) {
        return { ok: false, error: "No Ed25519 (EdDSA algo 22) public key found in key block" };
      }

      var matchedKey = null;
      var keyMatchedBy = "";
      if (sig.issuerFpr) {
        for (var i = 0; i < edKeys.length; i++) {
          if (edKeys[i].fingerprint === sig.issuerFpr) {
            matchedKey = edKeys[i];
            keyMatchedBy = "fingerprint";
            break;
          }
        }
        if (!matchedKey) {
          return {
            ok: false,
            error: "Key fingerprint mismatch: signature expects " + formatFingerprint(sig.issuerFpr),
            expectedFingerprint: sig.issuerFpr,
            keyId: sig.issuerKeyId
          };
        }
      } else if (sig.issuerKeyId) {
        for (var j = 0; j < edKeys.length; j++) {
          if (edKeys[j].keyId === sig.issuerKeyId) {
            matchedKey = edKeys[j];
            keyMatchedBy = "key-id";
            break;
          }
        }
        if (!matchedKey) {
          return {
            ok: false,
            error: "Key ID mismatch: signature expects " + sig.issuerKeyId,
            keyId: sig.issuerKeyId
          };
        }
      } else {
        matchedKey = edKeys[0];
        keyMatchedBy = "first-key";
      }

      var docBytes = sig.sigType === 0x01 ? canonicalizeTextBytes(msg) : msg;
      var trailer = concatBytes(
        new Uint8Array([0x04, 0xff]),
        u32be(sig.headerAndHashed.length)
      );
      var hashInput = concatBytes(docBytes, sig.headerAndHashed, trailer);
      var digest = await digestBytes(sig.hashAlgoName, hashInput);

      if (digest[0] !== sig.hash2[0] || digest[1] !== sig.hash2[1]) {
        return {
          ok: false,
          error: "Signature hash prefix mismatch (document or signature modified)",
          fingerprint: matchedKey.fingerprint,
          fingerprintFormatted: matchedKey.fingerprintFormatted,
          keyId: matchedKey.keyId,
          hashAlgo: sig.hashAlgoName
        };
      }

      var valid = await ed25519Verify(sig.sig64, digest, matchedKey.pubkeyBytes);
      if (!valid) {
        return {
          ok: false,
          error: "Ed25519 signature verification failed (invalid signature bytes)",
          fingerprint: matchedKey.fingerprint,
          fingerprintFormatted: matchedKey.fingerprintFormatted,
          keyId: matchedKey.keyId,
          hashAlgo: sig.hashAlgoName
        };
      }

      return {
        ok: true,
        fingerprint: matchedKey.fingerprint,
        fingerprintFormatted: matchedKey.fingerprintFormatted,
        keyId: matchedKey.keyId,
        userId: matchedKey.userId || sig.signerUid || "",
        signerUid: sig.signerUid || "",
        sigType: sig.sigType,
        sigTypeName: sig.sigTypeName,
        hashAlgo: sig.hashAlgoName,
        createdUnix: sig.createdUnix,
        createdIso: sig.createdIso,
        digestHex: toHex(digest),
        keyMatchedBy: keyMatchedBy
      };
    } catch (err) {
      return { ok: false, error: String((err && err.message) || err) };
    }
  }

  // --- OpenTimestamps v1 Merkle Path Tracer ---

  var OTS_MAGIC = [
    0x00, 0x4f, 0x70, 0x65, 0x6e, 0x54, 0x69, 0x6d, 0x65, 0x73, 0x74, 0x61,
    0x6d, 0x70, 0x73, 0x00, 0x00, 0x50, 0x72, 0x6f, 0x6f, 0x66, 0x00, 0xbf,
    0x89, 0xe2, 0xe8, 0x84, 0xe8, 0x92, 0x94
  ];
  var TAG_PENDING = "83dfe30d2ef90c8e";
  var TAG_BITCOIN = "0588960d73d71901";
  var TAG_LITECOIN = "06860d73d71901d7";
  var OP_SHA1 = 0x02;
  var OP_RIPEMD160 = 0x03;
  var OP_SHA256 = 0x08;
  var OP_APPEND = 0xf0;
  var OP_PREPEND = 0xf1;
  var OP_REVERSE = 0xf2;
  var OP_HEXLIFY = 0xf3;

  function OtsReader(bytes) {
    this.bytes = bytes;
    this.pos = 0;
  }
  OtsReader.prototype.byte = function () {
    if (this.pos >= this.bytes.length) throw new Error("Unexpected end of OTS proof");
    return this.bytes[this.pos++];
  };
  OtsReader.prototype.read = function (n) {
    if (n < 0 || this.pos + n > this.bytes.length) throw new Error("Unexpected end of OTS proof");
    var s = this.bytes.subarray(this.pos, this.pos + n);
    this.pos += n;
    return s;
  };
  OtsReader.prototype.varuint = function () {
    var value = 0;
    var shift = 0;
    while (true) {
      var b = this.byte();
      value += (b & 0x7f) * Math.pow(2, shift);
      if ((b & 0x80) === 0) return value;
      shift += 7;
      if (shift > 53) throw new Error("OTS varuint overflow");
    }
  };
  OtsReader.prototype.varbytes = function (maxLen) {
    var len = this.varuint();
    if (maxLen && len > maxLen) throw new Error("OTS varbytes exceeds limit");
    return this.read(len);
  };

  function parseOtsAttestation(reader) {
    var tagHex = toHex(reader.read(8));
    var payload = reader.varbytes(100000);
    var pr = new OtsReader(payload);
    if (tagHex === TAG_PENDING) {
      return { kind: "pending", uri: decodeUtf8(pr.varbytes(1024)), tagHex: tagHex };
    }
    if (tagHex === TAG_BITCOIN) {
      var btcHeight = pr.varuint();
      if (pr.pos !== payload.length) throw new Error("Trailing bytes in Bitcoin attestation");
      return { kind: "bitcoin", height: btcHeight, tagHex: tagHex };
    }
    if (tagHex === TAG_LITECOIN) {
      var ltcHeight = pr.varuint();
      if (pr.pos !== payload.length) throw new Error("Trailing bytes in Litecoin attestation");
      return { kind: "litecoin", height: ltcHeight, tagHex: tagHex };
    }
    return { kind: "unknown", tagHex: tagHex };
  }

  async function traceOtsProof(otsInput, leafDigestInput) {
    try {
      var proofBytes = otsInput instanceof Uint8Array ? otsInput : new Uint8Array(otsInput);
      var r = new OtsReader(proofBytes);
      var magic = r.read(OTS_MAGIC.length);
      for (var i = 0; i < OTS_MAGIC.length; i++) {
        if (magic[i] !== OTS_MAGIC[i]) {
          return { ok: false, error: "Invalid OpenTimestamps v1 magic header" };
        }
      }
      var ver = r.varuint();
      if (ver !== 1) return { ok: false, error: "Unsupported OTS version " + ver };
      var fileHashOp = r.byte();
      if (fileHashOp !== OP_SHA256) {
        return { ok: false, error: "Unsupported OTS file hash op 0x" + fileHashOp.toString(16) };
      }
      var fileDigest = r.read(32);
      var fileDigestHex = toHex(fileDigest);

      if (leafDigestInput !== undefined && leafDigestInput !== null) {
        var expectedLeaf =
          typeof leafDigestInput === "string"
            ? fromHex(leafDigestInput.trim().toLowerCase())
            : leafDigestInput instanceof Uint8Array
              ? leafDigestInput
              : new Uint8Array(leafDigestInput);
        if (!equalBytes(fileDigest, expectedLeaf)) {
          return {
            ok: false,
            error: "OTS leaf digest mismatch: proof commits to " + fileDigestHex,
            fileDigestHex: fileDigestHex
          };
        }
      }

      var totalOps = 0;
      var MAX_OPS = 2048;
      var MAX_DEPTH = 256;
      var attestedPaths = [];

      async function walk(msg, steps, depth) {
        if (depth > MAX_DEPTH) throw new Error("OTS tree depth limit exceeded");

        async function step(tag) {
          if (tag === 0x00) {
            var att = parseOtsAttestation(r);
            var rawHex = toHex(msg);
            var isChain = att.kind === "bitcoin" || att.kind === "litecoin";
            attestedPaths.push({
              kind: att.kind,
              height: att.height !== undefined ? att.height : null,
              uri: att.uri || null,
              tagHex: att.tagHex,
              rawDigestHex: rawHex,
              merkleRootHex: isChain ? reverseHex(rawHex) : null,
              steps: steps
            });
            return;
          }

          totalOps++;
          if (totalOps > MAX_OPS) throw new Error("OTS operation count limit exceeded");

          var opName;
          var operandHex = "";
          var nextMsg;

          if (tag === OP_SHA256) {
            opName = "SHA-256";
            nextMsg = await sha256Bytes(msg);
          } else if (tag === OP_SHA1) {
            opName = "SHA-1";
            nextMsg = sha1Bytes(msg);
          } else if (tag === OP_RIPEMD160) {
            opName = "RIPEMD-160";
            nextMsg = ripemd160Bytes(msg);
          } else if (tag === OP_APPEND) {
            var suffix = r.varbytes(65536);
            if (msg.length + suffix.length > 131072) throw new Error("OTS message size limit exceeded");
            opName = "APPEND";
            operandHex = toHex(suffix);
            nextMsg = concatBytes(msg, suffix);
          } else if (tag === OP_PREPEND) {
            var prefix = r.varbytes(65536);
            if (msg.length + prefix.length > 131072) throw new Error("OTS message size limit exceeded");
            opName = "PREPEND";
            operandHex = toHex(prefix);
            nextMsg = concatBytes(prefix, msg);
          } else if (tag === OP_REVERSE) {
            opName = "REVERSE";
            nextMsg = reverseBytes(msg);
          } else if (tag === OP_HEXLIFY) {
            opName = "HEXLIFY";
            nextMsg = encodeUtf8(toHex(msg));
          } else {
            throw new Error("Unsupported OTS op 0x" + tag.toString(16));
          }

          var entry = {
            index: steps.length + 1,
            op: opName,
            operandHex: operandHex,
            outputLen: nextMsg.length,
            digestHex: toHex(nextMsg)
          };
          await walk(nextMsg, steps.concat([entry]), depth + 1);
        }

        var tag = r.byte();
        while (tag === 0xff) {
          await step(r.byte());
          tag = r.byte();
        }
        await step(tag);
      }

      await walk(fileDigest, [], 0);
      if (r.pos !== proofBytes.length) {
        return { ok: false, error: "Trailing unparsed bytes at end of OTS proof (" + (proofBytes.length - r.pos) + " bytes)" };
      }

      var btcPaths = attestedPaths.filter(function (p) { return p.kind === "bitcoin"; });
      var pendingPaths = attestedPaths.filter(function (p) { return p.kind === "pending"; });
      var primary = btcPaths.length > 0 ? btcPaths[0] : (attestedPaths.length > 0 ? attestedPaths[0] : null);

      return {
        ok: true,
        fileDigestHex: fileDigestHex,
        btcHeight: btcPaths.length > 0 ? btcPaths[0].height : null,
        merkleRootHex: btcPaths.length > 0 ? btcPaths[0].merkleRootHex : null,
        steps: primary ? primary.steps : [],
        attestedPaths: attestedPaths,
        btcPaths: btcPaths,
        pendingPaths: pendingPaths,
        totalOps: totalOps,
        byteLength: proofBytes.length
      };
    } catch (err) {
      return { ok: false, error: String((err && err.message) || err) };
    }
  }

  var api = {
    toHex: toHex,
    fromHex: fromHex,
    reverseHex: reverseHex,
    concatBytes: concatBytes,
    equalBytes: equalBytes,
    decodeUtf8: decodeUtf8,
    encodeUtf8: encodeUtf8,
    shortHex: shortHex,
    formatFingerprint: formatFingerprint,
    formatUtcTimestamp: formatUtcTimestamp,
    sha1Bytes: sha1Bytes,
    ripemd160Bytes: ripemd160Bytes,
    sha256Bytes: sha256Bytes,
    sha512Bytes: sha512Bytes,
    crc24: crc24,
    parseArmor: parseArmor,
    parsePackets: parsePackets,
    parsePublicKeys: parsePublicKeys,
    parseDetachedSignature: parseDetachedSignature,
    canonicalizeTextBytes: canonicalizeTextBytes,
    ed25519Verify: ed25519Verify,
    verifyDetachedPgp: verifyDetachedPgp,
    traceOtsProof: traceOtsProof
  };

  if (root) root.MastercoinCryptoVerify = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof globalThis !== "undefined" ? globalThis : typeof window !== "undefined" ? window : this);
