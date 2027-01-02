/* Mastercoin Protocol Wire & Unified msc1 Codec Lab
 * Zero dependencies, strict CSP safe:
 * - Zero network calls, zero eval/Function, zero HTML injection sinks.
 * - Zero DOM element style mutations (budget bar rendered via <canvas> & CSS classes).
 * - Exports pure codecs on globalThis.MastercoinWireLab and module.exports (Node tests).
 */
(function (root) {
  "use strict";

  var BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
  var BECH32_GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  var BECH32M_CONST = 0x2bc830a3;
  var BECH32_CONST = 0x00000001;
  var BABY_BEAR_P = 0x78000001; // 2013265921
  var MIN_UNIFIED_BECH32M_LEN = 63;
  var MAX_UNIFIED_BECH32M_LEN = 128;
  var V0_PAYLOAD_BYTES = 33;
  var V1_PAYLOAD_BYTES = 66;
  var MAX_OP_RETURN_RELAY = 83;
  var MAX_INT_8_BYTES = 9223372036854775807n; // i64::MAX
  var MAX_U64 = 18446744073709551615n;
  var OMNI_MARKER = [0x6f, 0x6d, 0x6e, 0x69]; // "omni"
  var OMNI_MARKER_HEX = "6f6d6e69";
  var EXODUS_MAINNET = "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P";
  var EXODUS_TESTNET = "mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv";
  var PARKED_NOTE = "Wire codec live in mastercoin-wire; L1 consensus parked (spec-only today).";
  var MAX_HASH_ADDR_LEN = 256;
  var MAX_HASH_WIRE_LEN = 2048;

  var NETWORKS = {
    mainnet: { id: "mainnet", label: "Mainnet", hrp: "msc", prefix: "msc1", v0Len: 63, v1Len: 116 },
    signet: { id: "signet", label: "Signet", hrp: "smsc", prefix: "smsc1", v0Len: 64, v1Len: 117 },
    testnet: { id: "testnet", label: "Testnet", hrp: "tmsc", prefix: "tmsc1", v0Len: 64, v1Len: 117 },
    regtest: { id: "regtest", label: "Regtest", hrp: "rmsc", prefix: "rmsc1", v0Len: 64, v1Len: 117 }
  };

  var HRP_TO_NETWORK = {
    msc: NETWORKS.mainnet,
    smsc: NETWORKS.signet,
    tmsc: NETWORKS.testnet,
    rmsc: NETWORKS.regtest
  };

  var MCQR_SCHEMES = {
    1: { id: 1, hex: "0x01", name: "HashMerkleWotsSha256", desc: "32-byte WOTS+-SHA256 Merkle public root" },
    2: { id: 2, hex: "0x02", name: "SlhDsaSha2_128s", desc: "Reserved 32-byte NIST FIPS 205 SLH-DSA-SHA2-128s root" },
    3: { id: 3, hex: "0x03", name: "QsbScriptSha256", desc: "32-byte SHA-256(qsb_script_pubkey) commitment" }
  };

  var UNIFIED_GOLDEN_VECTORS = {
    V0_MAINNET: {
      id: "V0_MAINNET",
      label: "V0_MAINNET (63c)",
      address: "msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9srhmfr6"
    },
    V0_SIGNET: {
      id: "V0_SIGNET",
      label: "V0_SIGNET (64c)",
      address: "smsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9swf7tvu"
    },
    V1_MAINNET: {
      id: "V1_MAINNET",
      label: "V1_MAINNET (116c)",
      address: "msc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9ul680km"
    },
    V1_SIGNET: {
      id: "V1_SIGNET",
      label: "V1_SIGNET (117c)",
      address: "smsc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9u0hpdln"
    }
  };

  var SAVINGS_SUBACTIONS = {
    1: "SetOrTighten",
    2: "RequestChangeOrRemove",
    3: "CancelPendingChange"
  };

  var COMPROMISED_SUBACTIONS = {
    1: "ClawbackSend",
    2: "CompromisedSweep",
    3: "EarlyFinalize"
  };

  var SWEEP_ADDR_VERSIONS_20 = [0x00, 0x05, 0x6f, 0xc4, 0xff];
  var SWEEP_ADDR_VERSIONS_32 = [0xff, 0xfe];

  var WIRE_GOLDEN_PRESETS = [
    {
      id: "simple_send_v0",
      label: "Type 0 · Simple Send",
      shortLabel: "Type 0 (v0)",
      rawHex: "00000000000000010000000005f5e100",
      parked: false,
      summary: "prop=1, amount=100000000 (1.00000000 MSC)"
    },
    {
      id: "simple_send_v1",
      label: "Type 0 v1 · Reversible Send",
      shortLabel: "Type 0 (v1)",
      rawHex: "00010000000000010000000002faf08000000006",
      parked: true,
      summary: "prop=1, amount=50000000 (0.5), window=6 blocks"
    },
    {
      id: "send_to_many",
      label: "Type 7 · SendToMany (1)",
      shortLabel: "Type 7 (1)",
      rawHex: "000000070000000101010000000005f5e100",
      parked: false,
      summary: "prop=1, [(vout=1, amount=100000000)]"
    },
    {
      id: "savings_mark",
      label: "Type 10 · Savings Mark",
      shortLabel: "Type 10",
      rawHex: "0000000a020000009000",
      parked: true,
      summary: "sub=2 (RequestChangeOrRemove), window=144, flags=0"
    },
    {
      id: "savings_sweep",
      label: "Type 11 · Sweep (Exodus)",
      shortLabel: "Type 11 (sub 2)",
      rawHex: "0000000b0200946cb2e08075bcbaf157e47bcb67eb2b2339d242",
      parked: true,
      summary: "sub=2 (CompromisedSweep), P2PKH 1EXoDus...d242 (26 B)"
    },
    {
      id: "savings_clawback",
      label: "Type 11 · Clawback (sub 1)",
      shortLabel: "Type 11 (sub 1)",
      rawHex: "0000000b01000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
      parked: true,
      summary: "sub=1 (ClawbackSend), internal txid 0001..1f (37 B)"
    },
    {
      id: "savings_finalize",
      label: "Type 11 · Early Finalize (sub 3)",
      shortLabel: "Type 11 (sub 3)",
      rawHex: "0000000b03000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
      parked: true,
      summary: "sub=3 (EarlyFinalize), internal txid 0001..1f (37 B)"
    },
    {
      id: "rate_limit_mark",
      label: "Type 12 · Rate-Limit Mark",
      shortLabel: "Type 12",
      rawHex: "0000000c0000001f0000000005f5e10000000090000003f0",
      parked: true,
      summary: "prop=31, cap=100000000, window=144, delay=1008"
    },
    {
      id: "rate_limit_remove",
      label: "Type 14 · Rate-Limit Remove",
      shortLabel: "Type 14",
      rawHex: "0000000e0000001f",
      parked: true,
      summary: "prop=31 (8 B)"
    }
  ];

  /* ---------------- Byte & Hex Utilities ---------------- */

  function bytesToHex(bytes) {
    var out = "";
    for (var i = 0; i < bytes.length; i++) {
      var h = (bytes[i] & 0xff).toString(16);
      out += h.length === 1 ? "0" + h : h;
    }
    return out;
  }

  function hexToBytes(hex) {
    if (typeof hex !== "string") {
      return { ok: false, error: "Hex input must be a string." };
    }
    var clean = hex.replace(/\s+/g, "").toLowerCase();
    if (clean.startsWith("0x")) clean = clean.slice(2);
    if (clean.length === 0) {
      return { ok: true, bytes: [] };
    }
    if (clean.length % 2 !== 0) {
      return { ok: false, error: "Hex string must have an even number of characters." };
    }
    if (!/^[0-9a-f]+$/.test(clean)) {
      return { ok: false, error: "Hex string contains non-hex characters." };
    }
    var out = new Array(clean.length / 2);
    for (var i = 0; i < out.length; i++) {
      out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    }
    return { ok: true, bytes: out };
  }

  function reverseHexBytes(hex) {
    var parsed = hexToBytes(hex);
    if (!parsed.ok) return parsed;
    return { ok: true, bytes: parsed.bytes.slice().reverse(), hex: bytesToHex(parsed.bytes.slice().reverse()) };
  }

  function pushU16BE(out, v) {
    out.push((v >>> 8) & 0xff, v & 0xff);
  }

  function pushU32BE(out, v) {
    var u = v >>> 0;
    out.push((u >>> 24) & 0xff, (u >>> 16) & 0xff, (u >>> 8) & 0xff, u & 0xff);
  }

  function pushU64BE(out, v) {
    var b = BigInt(v);
    for (var shift = 56n; shift >= 0n; shift -= 8n) {
      out.push(Number((b >> shift) & 0xffn));
    }
  }

  function readU16BE(bytes, pos) {
    return ((bytes[pos] << 8) | bytes[pos + 1]) >>> 0;
  }

  function readU32BE(bytes, pos) {
    return (((bytes[pos] << 24) | (bytes[pos + 1] << 16) | (bytes[pos + 2] << 8) | bytes[pos + 3]) >>> 0);
  }

  function readU64BE(bytes, pos) {
    var v = 0n;
    for (var i = 0; i < 8; i++) {
      v = (v << 8n) | BigInt(bytes[pos + i]);
    }
    return v;
  }

  function parseStrictUInt(value, max, label) {
    if (typeof value === "bigint") {
      if (value < 0n || value > max) {
        return { ok: false, error: label + " must be in 0.." + max.toString() + "." };
      }
      return { ok: true, value: value };
    }
    var s = String(value === undefined || value === null ? "" : value).trim();
    if (!/^[0-9]+$/.test(s)) {
      return { ok: false, error: label + " must be a non-negative integer." };
    }
    var b = BigInt(s);
    if (b < 0n || b > max) {
      return { ok: false, error: label + " must be in 0.." + max.toString() + "." };
    }
    return { ok: true, value: b };
  }

  function parseU8(value, label) {
    var r = parseStrictUInt(value, 255n, label);
    return r.ok ? { ok: true, value: Number(r.value) } : r;
  }

  function parseU32(value, label) {
    var r = parseStrictUInt(value, 4294967295n, label);
    return r.ok ? { ok: true, value: Number(r.value) } : r;
  }

  function parseU64(value, label) {
    return parseStrictUInt(value, MAX_U64, label);
  }

  function formatUnits8(rawBigInt) {
    var negative = rawBigInt < 0n;
    var abs = negative ? -rawBigInt : rawBigInt;
    var whole = abs / 100000000n;
    var frac = (abs % 100000000n).toString().padStart(8, "0");
    return (negative ? "-" : "") + whole.toString() + "." + frac;
  }

  function hexToU32Hex(v) {
    return "0x" + (v >>> 0).toString(16).padStart(8, "0");
  }

  /* ---------------- Tab 1: BIP-350 Bech32m Unified msc1 Codec ---------------- */

  function hrpExpand(hrp) {
    var out = [];
    for (var i = 0; i < hrp.length; i++) {
      out.push(hrp.charCodeAt(i) >>> 5);
    }
    out.push(0);
    for (var j = 0; j < hrp.length; j++) {
      out.push(hrp.charCodeAt(j) & 31);
    }
    return out;
  }

  function bech32Polymod(values) {
    var chk = 1;
    for (var i = 0; i < values.length; i++) {
      var top = chk >>> 25;
      chk = (((chk & 0x01ffffff) << 5) ^ values[i]) >>> 0;
      for (var j = 0; j < 5; j++) {
        if ((top >>> j) & 1) {
          chk = (chk ^ BECH32_GEN[j]) >>> 0;
        }
      }
    }
    return chk >>> 0;
  }

  function createBech32mChecksum(hrp, dataWords) {
    var values = hrpExpand(hrp).concat(dataWords, [0, 0, 0, 0, 0, 0]);
    var pm = (bech32Polymod(values) ^ BECH32M_CONST) >>> 0;
    var out = [];
    for (var i = 0; i < 6; i++) {
      out.push((pm >>> (5 * (5 - i))) & 31);
    }
    return out;
  }

  function convertBits8To5(bytes) {
    var acc = 0;
    var bits = 0;
    var out = [];
    for (var i = 0; i < bytes.length; i++) {
      acc = ((acc << 8) | (bytes[i] & 0xff)) >>> 0;
      bits += 8;
      while (bits >= 5) {
        bits -= 5;
        out.push((acc >>> bits) & 31);
      }
    }
    if (bits > 0) {
      out.push((acc << (5 - bits)) & 31);
    }
    return out;
  }

  function convertBits5To8(words) {
    var acc = 0;
    var bits = 0;
    var out = [];
    for (var i = 0; i < words.length; i++) {
      var w = words[i];
      if (w < 0 || w >= 32) {
        return { ok: false, code: "InvalidCharacter", error: "5-bit word out of range 0..31." };
      }
      acc = ((acc << 5) | w) >>> 0;
      bits += 5;
      while (bits >= 8) {
        bits -= 8;
        out.push((acc >>> bits) & 0xff);
      }
    }
    if (bits >= 5 || (bits > 0 && ((acc << (8 - bits)) & 0xff) !== 0)) {
      return {
        ok: false,
        code: "InvalidPadding",
        error: "Non-zero or excess trailing bits in strict 5-to-8 bit decoding.",
        paddingBits: bits
      };
    }
    return { ok: true, bytes: out, paddingBits: bits };
  }

  function extractBabyBearLimbs(pkHashBytes) {
    var limbs = [];
    for (var i = 0; i < 8; i++) {
      limbs.push(readU32BE(pkHashBytes, i * 4));
    }
    return limbs;
  }

  function validatePkHash(pkHashBytes) {
    if (!pkHashBytes || pkHashBytes.length !== 32) {
      return { ok: false, code: "InvalidPayloadLength", error: "pk_hash must be exactly 32 bytes." };
    }
    var allZero = true;
    var limbs = extractBabyBearLimbs(pkHashBytes);
    for (var i = 0; i < 8; i++) {
      if (limbs[i] >= BABY_BEAR_P) {
        return {
          ok: false,
          code: "NonCanonicalDigest",
          error: "BabyBear limb[" + i + "] = " + limbs[i] + " (" + hexToU32Hex(limbs[i]) + ") >= 0x78000001 (" + BABY_BEAR_P + ").",
          limbs: limbs,
          badLimbIndex: i
        };
      }
      if (limbs[i] !== 0) allZero = false;
    }
    if (allZero) {
      return { ok: false, code: "ZeroPkHash", error: "pk_hash must not be all-zero.", limbs: limbs };
    }
    return { ok: true, limbs: limbs };
  }

  function validateMcqrRoot(rootBytes) {
    if (!rootBytes || rootBytes.length !== 32) {
      return { ok: false, code: "InvalidPayloadLength", error: "mcqr_pq_root must be exactly 32 bytes." };
    }
    var allZero = true;
    for (var i = 0; i < 32; i++) {
      if (rootBytes[i] !== 0) {
        allZero = false;
        break;
      }
    }
    if (allZero) {
      return { ok: false, code: "ZeroMcqrRoot", error: "mcqr_pq_root must not be all-zero." };
    }
    return { ok: true };
  }

  function classifyCharRoles(addr) {
    var lower = String(addr || "").toLowerCase();
    var sep = lower.lastIndexOf("1");
    var roles = new Array(lower.length);
    for (var i = 0; i < lower.length; i++) {
      if (sep > 0 && i < sep) roles[i] = "hrp";
      else if (i === sep) roles[i] = "sep";
      else if (sep > 0 && i >= lower.length - 6 && lower.length - sep > 6) roles[i] = "checksum";
      else if (sep > 0 && i === sep + 1) roles[i] = "version";
      else roles[i] = "data";
    }
    return roles;
  }

  function encodeUnifiedAddress(opts) {
    var netKey = String(opts && opts.network ? opts.network : "mainnet").toLowerCase();
    var net = NETWORKS[netKey] || HRP_TO_NETWORK[netKey];
    if (!net) {
      return { ok: false, code: "InvalidHrp", error: "Unsupported network '" + netKey + "'." };
    }
    var version = opts.version === undefined ? 0 : Number(opts.version);
    if (version !== 0 && version !== 1) {
      return {
        ok: false,
        code: "UnsupportedVersion",
        error: "Unsupported unified address version 0x" + (version & 0xff).toString(16).padStart(2, "0") + "."
      };
    }

    var pkBytes = null;
    if (opts.pkHashBytes) {
      pkBytes = Array.from(opts.pkHashBytes);
    } else if (Array.isArray(opts.limbs)) {
      if (opts.limbs.length !== 8) {
        return { ok: false, code: "InvalidPayloadLength", error: "Expected exactly 8 BabyBear limbs." };
      }
      pkBytes = [];
      for (var i = 0; i < 8; i++) {
        var lr = parseU32(opts.limbs[i], "limb[" + i + "]");
        if (!lr.ok) return { ok: false, code: "NonCanonicalDigest", error: lr.error };
        pushU32BE(pkBytes, lr.value);
      }
    } else if (typeof opts.pkHashHex === "string") {
      var parsedPk = hexToBytes(opts.pkHashHex);
      if (!parsedPk.ok) return { ok: false, code: "InvalidCharacter", error: "pk_hash hex: " + parsedPk.error };
      pkBytes = parsedPk.bytes;
    }
    var pkCheck = validatePkHash(pkBytes);
    if (!pkCheck.ok) return pkCheck;

    var payload = [version].concat(pkBytes);
    var mcqrScheme = null;
    var mcqrPqRootBytes = null;

    if (version === 1) {
      var schemeNum = opts.mcqrScheme === undefined ? 1 : Number(opts.mcqrScheme);
      mcqrScheme = MCQR_SCHEMES[schemeNum];
      if (!mcqrScheme) {
        return {
          ok: false,
          code: "UnsupportedMcqrScheme",
          error: "Unsupported MCQR scheme 0x" + (schemeNum & 0xff).toString(16).padStart(2, "0") + " (expected 0x01, 0x02, or 0x03)."
        };
      }
      if (opts.mcqrPqRootBytes) {
        mcqrPqRootBytes = Array.from(opts.mcqrPqRootBytes);
      } else if (typeof opts.mcqrPqRootHex === "string") {
        var parsedRoot = hexToBytes(opts.mcqrPqRootHex);
        if (!parsedRoot.ok) {
          return { ok: false, code: "InvalidCharacter", error: "mcqr_pq_root hex: " + parsedRoot.error };
        }
        mcqrPqRootBytes = parsedRoot.bytes;
      }
      var rootCheck = validateMcqrRoot(mcqrPqRootBytes);
      if (!rootCheck.ok) return rootCheck;
      payload.push(schemeNum);
      payload = payload.concat(mcqrPqRootBytes);
    }

    var dataWords = convertBits8To5(payload);
    var checksumWords = createBech32mChecksum(net.hrp, dataWords);
    var allWords = dataWords.concat(checksumWords);
    var chars = net.hrp + "1";
    for (var w = 0; w < allWords.length; w++) {
      chars += BECH32_CHARSET[allWords[w]];
    }
    var checksumStr = "";
    for (var c = 0; c < checksumWords.length; c++) {
      checksumStr += BECH32_CHARSET[checksumWords[c]];
    }
    return {
      ok: true,
      address: chars,
      network: net.id,
      hrp: net.hrp,
      version: version,
      payloadBytes: payload,
      payloadHex: bytesToHex(payload),
      pkHashHex: bytesToHex(pkBytes),
      limbs: pkCheck.limbs,
      mcqrScheme: mcqrScheme ? mcqrScheme.id : null,
      mcqrSchemeName: mcqrScheme ? mcqrScheme.name : null,
      mcqrPqRootHex: mcqrPqRootBytes ? bytesToHex(mcqrPqRootBytes) : null,
      dataWords: dataWords,
      checksumStr: checksumStr,
      charRoles: classifyCharRoles(chars)
    };
  }

  function decodeUnifiedAddress(addr) {
    if (typeof addr !== "string" || addr.length === 0) {
      return { ok: false, code: "Empty", error: "Unified address is empty.", detail: "Enter an msc1/smsc1/tmsc1/rmsc1 string (63..=128 chars)." };
    }
    var roles = classifyCharRoles(addr);
    if (addr.length < MIN_UNIFIED_BECH32M_LEN || addr.length > MAX_UNIFIED_BECH32M_LEN) {
      return {
        ok: false,
        code: "InvalidLength",
        error: "Address length " + addr.length + " outside allowed bounds 63..=128.",
        detail: "Canonical v0 is 63c (mainnet) / 64c (non-mainnet); v1 is 116c / 117c.",
        charRoles: roles
      };
    }

    var hasLower = false;
    var hasUpper = false;
    for (var i = 0; i < addr.length; i++) {
      var code = addr.charCodeAt(i);
      if (code < 0x21 || code > 0x7e) {
        return {
          ok: false,
          code: "InvalidCharacter",
          error: "Invalid or non-printable character at index " + i + ".",
          detail: "No silent whitespace trimming or non-ASCII characters are permitted.",
          charIndex: i,
          charRoles: roles
        };
      }
      if (code >= 0x61 && code <= 0x7a) hasLower = true;
      else if (code >= 0x41 && code <= 0x5a) hasUpper = true;
    }
    if (hasLower && hasUpper) {
      return {
        ok: false,
        code: "MixedCase",
        error: "Address mixes uppercase and lowercase ASCII characters.",
        detail: "BIP-350 forbids mixed case. Use all-lowercase (canonical) or all-uppercase (QR parity).",
        charRoles: roles
      };
    }

    var lower = addr.toLowerCase();
    var sep = lower.lastIndexOf("1");
    if (sep <= 0 || sep + 7 > lower.length) {
      return {
        ok: false,
        code: "MissingSeparator",
        error: "Missing or misplaced '1' Bech32m separator.",
        detail: "Requires a non-empty HRP, separator '1', and at least 7 chars after '1'.",
        charRoles: roles
      };
    }

    var hrp = lower.slice(0, sep);
    var net = HRP_TO_NETWORK[hrp];
    if (!net) {
      return {
        ok: false,
        code: "InvalidHrp",
        error: "Unsupported HRP '" + hrp + "' (expected msc, smsc, tmsc, or rmsc).",
        detail: "Legacy prefixes (mscp1, mscq1) and deferred pool prefixes (mscpool1) fail closed.",
        charRoles: roles
      };
    }

    var dataStr = lower.slice(sep + 1);
    var dataWords = [];
    for (var k = 0; k < dataStr.length; k++) {
      var idx = BECH32_CHARSET.indexOf(dataStr[k]);
      if (idx === -1) {
        return {
          ok: false,
          code: "InvalidCharacter",
          error: "Invalid Bech32 character '" + dataStr[k] + "' at index " + (sep + 1 + k) + ".",
          detail: "Excluded chars are '1', 'b', 'i', and 'o'. Allowed: " + BECH32_CHARSET,
          charIndex: sep + 1 + k,
          charRoles: roles
        };
      }
      dataWords.push(idx);
    }

    var pmValues = hrpExpand(hrp).concat(dataWords);
    var polymod = bech32Polymod(pmValues);
    if (polymod !== BECH32M_CONST) {
      var isPlainBech32 = polymod === BECH32_CONST;
      return {
        ok: false,
        code: "InvalidChecksum",
        error: isPlainBech32
          ? "Plain BIP-173 Bech32 checksum detected (polymod=0x00000001); BIP-350 Bech32m required."
          : "Bech32m checksum mismatch: polymod=" + hexToU32Hex(polymod) + " (expected 0x2bc830a3).",
        detail: "BIP-350 BCH code guarantees detection of up to 4 substitution errors within 89 chars.",
        polymod: polymod,
        isPlainBech32: isPlainBech32,
        charRoles: roles
      };
    }

    var payloadWords = dataWords.slice(0, dataWords.length - 6);
    var conv = convertBits5To8(payloadWords);
    if (!conv.ok) {
      return {
        ok: false,
        code: conv.code,
        error: conv.error,
        detail: "Direct MSB-first 8->5 packing requires zero trailing pad bits (< 5 bits).",
        charRoles: roles
      };
    }

    var payload = conv.bytes;
    if (payload.length === 0) {
      return {
        ok: false,
        code: "InvalidPayloadLength",
        error: "Decoded payload is empty.",
        charRoles: roles
      };
    }

    var version = payload[0];
    if (version === 0) {
      if (payload.length !== V0_PAYLOAD_BYTES) {
        return {
          ok: false,
          code: "InvalidPayloadLength",
          error: "v0 payload must be exactly 33 bytes, got " + payload.length + ".",
          charRoles: roles
        };
      }
      var pk0 = payload.slice(1, 33);
      var chk0 = validatePkHash(pk0);
      if (!chk0.ok) {
        return {
          ok: false,
          code: chk0.code,
          error: chk0.error,
          detail: "Every pk_hash limb (8 x u32be) must be < 0x78000001 and pk_hash must be non-zero.",
          charRoles: roles
        };
      }
      return {
        ok: true,
        address: addr,
        normalized: lower,
        network: net.id,
        networkLabel: net.label,
        hrp: hrp,
        version: 0,
        versionLabel: "ShieldedStarkV0 (0x00)",
        payloadBytes: payload,
        payloadHex: bytesToHex(payload),
        pkHashBytes: pk0,
        pkHashHex: bytesToHex(pk0),
        limbs: chk0.limbs,
        mcqrScheme: null,
        mcqrSchemeName: null,
        mcqrPqRootBytes: null,
        mcqrPqRootHex: null,
        dataWords: payloadWords,
        checksumStr: dataStr.slice(-6),
        separatorIndex: sep,
        paddingBits: conv.paddingBits,
        polymod: polymod,
        charRoles: roles
      };
    }

    if (version === 1) {
      if (payload.length !== V1_PAYLOAD_BYTES) {
        return {
          ok: false,
          code: "InvalidPayloadLength",
          error: "v1 payload must be exactly 66 bytes, got " + payload.length + ".",
          charRoles: roles
        };
      }
      var pk1 = payload.slice(1, 33);
      var chk1 = validatePkHash(pk1);
      if (!chk1.ok) {
        return {
          ok: false,
          code: chk1.code,
          error: chk1.error,
          detail: "Every pk_hash limb (8 x u32be) must be < 0x78000001 and pk_hash must be non-zero.",
          charRoles: roles
        };
      }
      var schemeByte = payload[33];
      var scheme = MCQR_SCHEMES[schemeByte];
      if (!scheme) {
        return {
          ok: false,
          code: "UnsupportedMcqrScheme",
          error: "Unsupported MCQR scheme byte 0x" + schemeByte.toString(16).padStart(2, "0") + ".",
          detail: "Valid schemes: 0x01 HashMerkleWotsSha256, 0x02 SlhDsaSha2_128s, 0x03 QsbScriptSha256.",
          charRoles: roles
        };
      }
      var pqRoot = payload.slice(34, 66);
      var rootChk = validateMcqrRoot(pqRoot);
      if (!rootChk.ok) {
        return {
          ok: false,
          code: rootChk.code,
          error: rootChk.error,
          detail: "v1 mcqr_pq_root (32 bytes) must be non-zero.",
          charRoles: roles
        };
      }
      return {
        ok: true,
        address: addr,
        normalized: lower,
        network: net.id,
        networkLabel: net.label,
        hrp: hrp,
        version: 1,
        versionLabel: "ShieldedMcqrV1 (0x01)",
        payloadBytes: payload,
        payloadHex: bytesToHex(payload),
        pkHashBytes: pk1,
        pkHashHex: bytesToHex(pk1),
        limbs: chk1.limbs,
        mcqrScheme: scheme.id,
        mcqrSchemeHex: scheme.hex,
        mcqrSchemeName: scheme.name,
        mcqrSchemeDesc: scheme.desc,
        mcqrPqRootBytes: pqRoot,
        mcqrPqRootHex: bytesToHex(pqRoot),
        dataWords: payloadWords,
        checksumStr: dataStr.slice(-6),
        separatorIndex: sep,
        paddingBits: conv.paddingBits,
        polymod: polymod,
        charRoles: roles
      };
    }

    return {
      ok: false,
      code: "UnsupportedVersion",
      error: "Unsupported unified address version 0x" + version.toString(16).padStart(2, "0") + ".",
      detail: "Only v0 (0x00, 33 B) and v1 (0x01, 66 B) are defined.",
      charRoles: roles
    };
  }

  function decodeUnifiedAddressFor(expectedNetwork, addr) {
    var dec = decodeUnifiedAddress(addr);
    if (!dec.ok) return dec;
    if (dec.network !== expectedNetwork) {
      return {
        ok: false,
        code: "WrongNetwork",
        error: "Address belongs to " + dec.network + " (" + dec.hrp + "1), expected " + expectedNetwork + ".",
        detail: "All 12 cross-network pairs (including Signet vs Testnet) fail closed.",
        charRoles: dec.charRoles
      };
    }
    return dec;
  }

  function flipBech32CharAt(addr, index) {
    if (typeof addr !== "string" || index < 0 || index >= addr.length) return addr;
    var ch = addr[index];
    var lower = ch.toLowerCase();
    var isUpper = ch !== lower;
    var sep = addr.lastIndexOf("1");
    var next;
    if (index > sep) {
      var pos = BECH32_CHARSET.indexOf(lower);
      next = pos >= 0 ? BECH32_CHARSET[(pos + 1) % BECH32_CHARSET.length] : "q";
    } else if (index === sep) {
      next = "p";
    } else {
      next = lower === "m" ? "n" : (lower === "s" ? "t" : "x");
    }
    if (isUpper) next = next.toUpperCase();
    return addr.slice(0, index) + next + addr.slice(index + 1);
  }

  /* ---------------- Tab 2: Class C OP_RETURN Codec ---------------- */

  function frameClassCOpReturn(rawBytes) {
    var pushed = OMNI_MARKER.concat(rawBytes);
    var pushBytes;
    var pushLabel;
    if (pushed.length <= 75) {
      pushBytes = [pushed.length];
      pushLabel = "Direct push (len=" + pushed.length + ")";
    } else if (pushed.length <= 255) {
      pushBytes = [0x4c, pushed.length];
      pushLabel = "OP_PUSHDATA1 (4c " + pushed.length.toString(16).padStart(2, "0") + ")";
    } else if (pushed.length <= 65535) {
      pushBytes = [0x4d, pushed.length & 0xff, (pushed.length >>> 8) & 0xff];
      pushLabel = "OP_PUSHDATA2 (4d len16le=" + pushed.length + ")";
    } else {
      return { ok: false, error: "Payload exceeds OP_PUSHDATA2 ceiling (65,535 bytes)." };
    }
    var scriptBytes = [0x6a].concat(pushBytes, pushed);
    var framingSlices = [
      {
        name: "OP_RETURN",
        role: "frame",
        offset: 0,
        length: 1,
        hex: "6a",
        value: "0x6a",
        note: "Bitcoin NULL_DATA unspendable output opcode."
      },
      {
        name: "Push len",
        role: "frame",
        offset: 1,
        length: pushBytes.length,
        hex: bytesToHex(pushBytes),
        value: pushLabel,
        note: pushed.length <= 75
          ? "Canonical single-byte length prefix (<= 75 B pushed data)."
          : "Pushed data is " + pushed.length + " B (> 75 B), so canonical Bitcoin script requires OP_PUSHDATA1 (0x4c)."
      },
      {
        name: "Marker",
        role: "marker",
        offset: 1 + pushBytes.length,
        length: 4,
        hex: OMNI_MARKER_HEX,
        value: "\"omni\"",
        note: "4-byte Class C protocol tag identifying Omni/Mastercoin payloads."
      }
    ];
    return {
      ok: true,
      rawBytes: rawBytes,
      rawHex: bytesToHex(rawBytes),
      pushedLength: pushed.length,
      scriptBytes: scriptBytes,
      scriptHex: bytesToHex(scriptBytes),
      scriptLength: scriptBytes.length,
      pushOpcodeLength: pushBytes.length,
      fitsRelay: scriptBytes.length <= MAX_OP_RETURN_RELAY,
      relayMargin: MAX_OP_RETURN_RELAY - scriptBytes.length,
      framingSlices: framingSlices
    };
  }

  function unwrapClassCOpReturn(scriptBytes) {
    if (scriptBytes.length < 6 || scriptBytes[0] !== 0x6a) {
      return { ok: false, error: "Not a Class C OP_RETURN script (must begin with 0x6a)." };
    }
    var op = scriptBytes[1];
    var pos = 2;
    var pushLen = 0;
    var nonCanonicalPush = false;
    if (op <= 75) {
      pushLen = op;
    } else if (op === 0x4c) {
      if (pos + 1 > scriptBytes.length) return { ok: false, error: "Truncated OP_PUSHDATA1 length byte." };
      pushLen = scriptBytes[pos];
      pos += 1;
      if (pushLen <= 75) nonCanonicalPush = true;
    } else if (op === 0x4d) {
      if (pos + 2 > scriptBytes.length) return { ok: false, error: "Truncated OP_PUSHDATA2 length bytes." };
      pushLen = scriptBytes[pos] | (scriptBytes[pos + 1] << 8);
      pos += 2;
      if (pushLen <= 255) nonCanonicalPush = true;
    } else {
      return { ok: false, error: "Unsupported push opcode 0x" + op.toString(16).padStart(2, "0") + " after OP_RETURN." };
    }
    if (pos + pushLen !== scriptBytes.length) {
      return {
        ok: false,
        error: "OP_RETURN push length (" + pushLen + ") does not match remaining script bytes (" + (scriptBytes.length - pos) + ")."
      };
    }
    if (pushLen < 4 ||
        scriptBytes[pos] !== OMNI_MARKER[0] ||
        scriptBytes[pos + 1] !== OMNI_MARKER[1] ||
        scriptBytes[pos + 2] !== OMNI_MARKER[2] ||
        scriptBytes[pos + 3] !== OMNI_MARKER[3]) {
      return { ok: false, error: "Missing 4-byte \"omni\" (6f6d6e69) Class C marker." };
    }
    var rawBytes = scriptBytes.slice(pos + 4);
    var framed = frameClassCOpReturn(rawBytes);
    if (!framed.ok) return framed;
    return {
      ok: true,
      rawBytes: rawBytes,
      scriptLength: scriptBytes.length,
      nonCanonicalPush: nonCanonicalPush,
      framing: framed
    };
  }

  function makeSlice(name, role, baseOffset, bytes, start, len, value, note) {
    return {
      name: name,
      role: role,
      offset: baseOffset + start,
      length: len,
      hex: bytesToHex(bytes.slice(start, start + len)),
      value: value,
      note: note
    };
  }

  function encodeClassCPayload(spec) {
    if (!spec || typeof spec !== "object") {
      return { ok: false, error: "Payload specification object required." };
    }
    var kind = spec.kind;
    var raw = [];

    if (kind === "simple_send_v0") {
      var p0 = parseU32(spec.propertyId, "property_id");
      var a0 = parseU64(spec.amount, "amount");
      if (!p0.ok) return p0;
      if (!a0.ok) return a0;
      pushU16BE(raw, 0);
      pushU16BE(raw, 0);
      pushU32BE(raw, p0.value);
      pushU64BE(raw, a0.value);
    } else if (kind === "simple_send_v1") {
      var p1 = parseU32(spec.propertyId, "property_id");
      var a1 = parseU64(spec.amount, "amount");
      var w1 = parseU32(spec.windowBlocks, "window_blocks");
      if (!p1.ok) return p1;
      if (!a1.ok) return a1;
      if (!w1.ok) return w1;
      if (p1.value === 0) return { ok: false, error: "SimpleSend v1 property_id must be non-zero." };
      if (a1.value === 0n || a1.value > MAX_INT_8_BYTES) {
        return { ok: false, error: "SimpleSend v1 amount must be in 1..=" + MAX_INT_8_BYTES.toString() + "." };
      }
      if (w1.value === 0) return { ok: false, error: "SimpleSend v1 window_blocks must be non-zero." };
      pushU16BE(raw, 1);
      pushU16BE(raw, 0);
      pushU32BE(raw, p1.value);
      pushU64BE(raw, a1.value);
      pushU32BE(raw, w1.value);
    } else if (kind === "send_to_many") {
      var p7 = parseU32(spec.propertyId, "property_id");
      if (!p7.ok) return p7;
      var entries = Array.isArray(spec.outputs) ? spec.outputs : [];
      if (entries.length > 255) return { ok: false, error: "SendToMany supports at most 255 outputs (u8 count)." };
      pushU16BE(raw, 0);
      pushU16BE(raw, 7);
      pushU32BE(raw, p7.value);
      raw.push(entries.length);
      for (var i = 0; i < entries.length; i++) {
        var vo = parseU8(entries[i].vout, "output[" + i + "].vout");
        var am = parseU64(entries[i].amount, "output[" + i + "].amount");
        if (!vo.ok) return vo;
        if (!am.ok) return am;
        raw.push(vo.value);
        pushU64BE(raw, am.value);
      }
    } else if (kind === "savings_mark") {
      var sub10 = parseU8(spec.subaction, "subaction");
      var w10 = parseU32(spec.windowBlocks, "window_blocks");
      var fl10 = spec.flags === undefined ? { ok: true, value: 0 } : parseU8(spec.flags, "flags");
      if (!sub10.ok) return sub10;
      if (!w10.ok) return w10;
      if (!fl10.ok) return fl10;
      if (!SAVINGS_SUBACTIONS[sub10.value]) {
        return { ok: false, error: "SavingsMark subaction must be 1, 2, or 3." };
      }
      if (fl10.value !== 0) {
        return { ok: false, error: "SavingsMark reserved flags must be 0 in v0." };
      }
      if (sub10.value === 1 && w10.value === 0) {
        return { ok: false, error: "SavingsMark SetOrTighten window_blocks must be non-zero." };
      }
      if (sub10.value === 3 && w10.value !== 0) {
        return { ok: false, error: "SavingsMark CancelPendingChange window_blocks must be 0." };
      }
      pushU16BE(raw, 0);
      pushU16BE(raw, 10);
      raw.push(sub10.value);
      pushU32BE(raw, w10.value);
      raw.push(fl10.value);
    } else if (kind === "savings_compromised") {
      var sub11 = parseU8(spec.subaction, "subaction");
      if (!sub11.ok) return sub11;
      if (!COMPROMISED_SUBACTIONS[sub11.value]) {
        return { ok: false, error: "SavingsCompromised subaction must be 1, 2, or 3." };
      }
      pushU16BE(raw, 0);
      pushU16BE(raw, 11);
      raw.push(sub11.value);
      if (sub11.value === 2) {
        var addrHex = spec.addressBytesHex;
        var parsedAddr = hexToBytes(addrHex);
        if (!parsedAddr.ok) return { ok: false, error: "address_bytes hex: " + parsedAddr.error };
        var ab = parsedAddr.bytes;
        if (ab.length !== 21 && ab.length !== 33) {
          return { ok: false, error: "Sweep address_bytes must be 21 B (version+hash160) or 33 B (witness_ver+program)." };
        }
        var aver = ab[0];
        var allowed = ab.length === 33 ? SWEEP_ADDR_VERSIONS_32 : SWEEP_ADDR_VERSIONS_20;
        if (allowed.indexOf(aver) === -1) {
          return {
            ok: false,
            error: "Invalid address version 0x" + aver.toString(16).padStart(2, "0") + " for " + (ab.length - 1) + "-byte hash."
          };
        }
        raw = raw.concat(ab);
      } else {
        var txidBytes;
        if (typeof spec.displayTxidHex === "string" && spec.displayTxidHex.trim().length > 0) {
          var rev = reverseHexBytes(spec.displayTxidHex);
          if (!rev.ok) return { ok: false, error: "display_txid hex: " + rev.error };
          txidBytes = rev.bytes;
        } else {
          var internal = hexToBytes(spec.targetTxidHex || "");
          if (!internal.ok) return { ok: false, error: "target_txid hex: " + internal.error };
          txidBytes = internal.bytes;
        }
        if (txidBytes.length !== 32) {
          return { ok: false, error: "target_txid must be exactly 32 bytes (64 hex chars)." };
        }
        raw = raw.concat(txidBytes);
      }
    } else if (kind === "rate_limit_mark") {
      var p12 = parseU32(spec.propertyId, "property_id");
      var cap12 = parseU64(spec.cap, "cap");
      var w12 = parseU32(spec.windowBlocks, "window_blocks");
      var d12 = parseU32(spec.removalDelay, "removal_delay");
      if (!p12.ok) return p12;
      if (!cap12.ok) return cap12;
      if (!w12.ok) return w12;
      if (!d12.ok) return d12;
      if (p12.value === 0) return { ok: false, error: "RateLimitMark property_id must be non-zero." };
      if (cap12.value === 0n || cap12.value > MAX_INT_8_BYTES) {
        return { ok: false, error: "RateLimitMark cap must be in 1..=" + MAX_INT_8_BYTES.toString() + "." };
      }
      if (w12.value === 0 || d12.value === 0) {
        return { ok: false, error: "RateLimitMark window_blocks and removal_delay must be non-zero." };
      }
      pushU16BE(raw, 0);
      pushU16BE(raw, 12);
      pushU32BE(raw, p12.value);
      pushU64BE(raw, cap12.value);
      pushU32BE(raw, w12.value);
      pushU32BE(raw, d12.value);
    } else if (kind === "rate_limit_remove") {
      var p14 = parseU32(spec.propertyId, "property_id");
      if (!p14.ok) return p14;
      if (p14.value === 0) return { ok: false, error: "RateLimitRemove property_id must be non-zero." };
      pushU16BE(raw, 0);
      pushU16BE(raw, 14);
      pushU32BE(raw, p14.value);
    } else {
      return { ok: false, error: "Unsupported payload kind '" + kind + "'." };
    }

    return decodeClassCPayload(bytesToHex(raw));
  }

  function decodeClassCPayload(hexInput) {
    var parsed = hexToBytes(hexInput);
    if (!parsed.ok) return parsed;
    var inputBytes = parsed.bytes;
    if (inputBytes.length === 0) {
      return { ok: false, error: "Payload hex is empty." };
    }

    var wasFramed = false;
    var nonCanonicalPush = false;
    var raw = inputBytes;
    if (inputBytes[0] === 0x6a) {
      var unwrapped = unwrapClassCOpReturn(inputBytes);
      if (!unwrapped.ok) return unwrapped;
      raw = unwrapped.rawBytes;
      wasFramed = true;
      nonCanonicalPush = unwrapped.nonCanonicalPush;
    }

    if (raw.length < 4) {
      return { ok: false, error: "Raw Omni payload must be at least 4 bytes (version u16 + type u16)." };
    }

    var framed = frameClassCOpReturn(raw);
    if (!framed.ok) return framed;

    var base = framed.pushOpcodeLength + 5; // 6a + push + omni(4)
    var version = readU16BE(raw, 0);
    var txType = readU16BE(raw, 2);
    var payloadSlices = [
      makeSlice("Version", "header", base, raw, 0, 2, String(version) + " (" + hexToU32Hex(version).slice(6) + ")", "2-byte big-endian transaction version."),
      makeSlice("Type", "header", base, raw, 2, 2, String(txType) + " (0x" + txType.toString(16).padStart(4, "0") + ")", "2-byte big-endian Omni message type ID.")
    ];

    var kind = "unknown";
    var typeLabel = "Unknown (v" + version + ", type " + txType + ")";
    var parked = false;
    var fields = { version: version, txType: txType };

    if (version === 0 && txType === 0) {
      if (raw.length !== 16) {
        return { ok: false, error: "SimpleSend v0 must be exactly 16 bytes, got " + raw.length + "." };
      }
      var prop0 = readU32BE(raw, 4);
      var amt0 = readU64BE(raw, 8);
      kind = "simple_send_v0";
      typeLabel = "Simple Send v0 (Type 0)";
      fields = { kind: kind, version: 0, txType: 0, propertyId: prop0, amount: amt0 };
      payloadSlices.push(
        makeSlice("Property ID", "prop", base, raw, 4, 4, String(prop0), "u32be property identifier (1 = MSC, 2 = TMSC, 31 = USDT)."),
        makeSlice("Amount", "amount", base, raw, 8, 8, amt0.toString() + " (" + formatUnits8(amt0) + ")", "Exact u64be divisible units (10^8) decoded with BigInt.")
      );
    } else if (version === 1 && txType === 0) {
      if (raw.length !== 20) {
        return { ok: false, error: "SimpleSend v1 (reversible) must be exactly 20 bytes, got " + raw.length + "." };
      }
      var prop1 = readU32BE(raw, 4);
      var amt1 = readU64BE(raw, 8);
      var win1 = readU32BE(raw, 16);
      if (prop1 === 0) return { ok: false, error: "SimpleSend v1 property_id must be non-zero." };
      if (amt1 === 0n || amt1 > MAX_INT_8_BYTES) {
        return { ok: false, error: "SimpleSend v1 amount must be in 1..=" + MAX_INT_8_BYTES.toString() + "." };
      }
      if (win1 === 0) return { ok: false, error: "SimpleSend v1 window_blocks must be non-zero." };
      kind = "simple_send_v1";
      typeLabel = "Reversible Simple Send v1 (Type 0 v1)";
      parked = true;
      fields = { kind: kind, version: 1, txType: 0, propertyId: prop1, amount: amt1, windowBlocks: win1 };
      payloadSlices.push(
        makeSlice("Property ID", "prop", base, raw, 4, 4, String(prop1), "Non-zero u32be property identifier."),
        makeSlice("Amount", "amount", base, raw, 8, 8, amt1.toString() + " (" + formatUnits8(amt1) + ")", "Exact u64be amount in 1..=i64::MAX (BigInt)."),
        makeSlice("Window", "window", base, raw, 16, 4, String(win1) + " blocks", "u32be non-zero reversibility window in Bitcoin blocks.")
      );
    } else if (version === 0 && txType === 7) {
      if (raw.length < 9) {
        return { ok: false, error: "SendToMany truncated: need at least 9 bytes, got " + raw.length + "." };
      }
      var prop7 = readU32BE(raw, 4);
      var count = raw[8];
      var wantLen = 9 + count * 9;
      if (raw.length !== wantLen) {
        return { ok: false, error: "SendToMany count=" + count + " requires exactly " + wantLen + " bytes, got " + raw.length + "." };
      }
      var outputs = [];
      payloadSlices.push(
        makeSlice("Property ID", "prop", base, raw, 4, 4, String(prop7), "u32be property identifier."),
        makeSlice("Count", "header", base, raw, 8, 1, String(count), "u8 recipient entry count (total raw = 9 + 9 * count).")
      );
      for (var j = 0; j < count; j++) {
        var off = 9 + j * 9;
        var vout = raw[off];
        var amt7 = readU64BE(raw, off + 1);
        outputs.push({ vout: vout, amount: amt7 });
        payloadSlices.push(
          makeSlice("Out[" + j + "] vout", "addr", base, raw, off, 1, "vout " + vout, "Target output index in the Bitcoin transaction."),
          makeSlice("Out[" + j + "] amt", "amount", base, raw, off + 1, 8, amt7.toString(), "u64be amount for output #" + vout + " (BigInt).")
        );
      }
      kind = "send_to_many";
      typeLabel = "SendToMany (Type 7)";
      fields = { kind: kind, version: 0, txType: 7, propertyId: prop7, count: count, outputs: outputs };
    } else if (version === 0 && txType === 10) {
      if (raw.length !== 10) {
        return { ok: false, error: "SavingsMark must be exactly 10 bytes, got " + raw.length + "." };
      }
      var sub10 = raw[4];
      var sub10Name = SAVINGS_SUBACTIONS[sub10];
      if (!sub10Name) return { ok: false, error: "Invalid SavingsMark subaction " + sub10 + " (expected 1, 2, or 3)." };
      var win10 = readU32BE(raw, 5);
      var flags10 = raw[9];
      if (flags10 !== 0) {
        return { ok: false, error: "SavingsMark reserved flags must be 0 in v0, got 0x" + flags10.toString(16).padStart(2, "0") + "." };
      }
      if (sub10 === 1 && win10 === 0) return { ok: false, error: "SavingsMark SET_OR_TIGHTEN window_blocks must be non-zero." };
      if (sub10 === 3 && win10 !== 0) return { ok: false, error: "SavingsMark CANCEL_PENDING_CHANGE window_blocks must be 0." };
      kind = "savings_mark";
      typeLabel = "Savings Mark (Type 10)";
      parked = true;
      fields = { kind: kind, version: 0, txType: 10, subaction: sub10, subactionName: sub10Name, windowBlocks: win10, flags: flags10 };
      payloadSlices.push(
        makeSlice("Subaction", "prop", base, raw, 4, 1, sub10 + " (" + sub10Name + ")", "1=SetOrTighten, 2=RequestChangeOrRemove, 3=CancelPendingChange."),
        makeSlice("Window", "window", base, raw, 5, 4, String(win10) + " blocks", "u32be block window (0 means remove for subaction 2)."),
        makeSlice("Flags", "checksum", base, raw, 9, 1, "0x00", "Reserved flags byte; non-zero is rejected fail-closed.")
      );
    } else if (version === 0 && txType === 11) {
      if (raw.length < 5) return { ok: false, error: "SavingsCompromised truncated: missing subaction byte." };
      var sub11 = raw[4];
      var sub11Name = COMPROMISED_SUBACTIONS[sub11];
      if (!sub11Name) return { ok: false, error: "Invalid SavingsCompromised subaction " + sub11 + " (expected 1, 2, or 3)." };
      kind = "savings_compromised";
      typeLabel = "Savings Compromised (Type 11)";
      parked = true;
      payloadSlices.push(
        makeSlice("Subaction", "prop", base, raw, 4, 1, sub11 + " (" + sub11Name + ")", "1=ClawbackSend, 2=CompromisedSweep, 3=EarlyFinalize.")
      );
      if (sub11 === 2) {
        var rem = raw.length - 5;
        if (rem !== 21 && rem !== 33) {
          return { ok: false, error: "SavingsCompromised sweep address field must be 21 or 33 bytes, got " + rem + "." };
        }
        var addrVer = raw[5];
        var okVer = rem === 33 ? SWEEP_ADDR_VERSIONS_32.indexOf(addrVer) !== -1 : SWEEP_ADDR_VERSIONS_20.indexOf(addrVer) !== -1;
        if (!okVer) {
          return {
            ok: false,
            error: "SavingsCompromised sweep address version 0x" + addrVer.toString(16).padStart(2, "0") + " invalid for " + (rem - 1) + "-byte hash."
          };
        }
        var addrBytes = raw.slice(5);
        var addrHex = bytesToHex(addrBytes);
        fields = {
          kind: kind,
          version: 0,
          txType: 11,
          subaction: 2,
          subactionName: sub11Name,
          addressVersion: addrVer,
          addressBytesHex: addrHex
        };
        payloadSlices.push(
          makeSlice("Addr Ver", "window", base, raw, 5, 1, "0x" + addrVer.toString(16).padStart(2, "0"), "Freeze/Type-185 style version byte (0x00=P2PKH, 0x05=P2SH, 0xff=v0, 0xfe=v1)."),
          makeSlice("Addr Hash", "addr", base, raw, 6, rem - 1, bytesToHex(raw.slice(6)), (rem - 1) + "-byte destination hash or witness program.")
        );
      } else {
        if (raw.length !== 37) {
          return { ok: false, error: "SavingsCompromised clawback/finalize must be exactly 37 bytes, got " + raw.length + "." };
        }
        var internalBytes = raw.slice(5, 37);
        var displayBytes = internalBytes.slice().reverse();
        var internalHex = bytesToHex(internalBytes);
        var displayHex = bytesToHex(displayBytes);
        fields = {
          kind: kind,
          version: 0,
          txType: 11,
          subaction: sub11,
          subactionName: sub11Name,
          targetTxidHex: internalHex,
          displayTxidHex: displayHex
        };
        payloadSlices.push(
          makeSlice("Target txid (internal)", "addr", base, raw, 5, 32, "display: " + displayHex.slice(0, 16) + "...", "32-byte internal byte order (reversed relative to RPC display txid hex).")
        );
      }
    } else if (version === 0 && txType === 12) {
      if (raw.length !== 24) {
        return { ok: false, error: "RateLimitMark must be exactly 24 bytes, got " + raw.length + "." };
      }
      var prop12 = readU32BE(raw, 4);
      var cap12 = readU64BE(raw, 8);
      var win12 = readU32BE(raw, 16);
      var del12 = readU32BE(raw, 20);
      if (prop12 === 0) return { ok: false, error: "RateLimitMark property_id must be non-zero." };
      if (cap12 === 0n || cap12 > MAX_INT_8_BYTES) {
        return { ok: false, error: "RateLimitMark cap must be in 1..=" + MAX_INT_8_BYTES.toString() + "." };
      }
      if (win12 === 0 || del12 === 0) {
        return { ok: false, error: "RateLimitMark window_blocks and removal_delay must be non-zero." };
      }
      kind = "rate_limit_mark";
      typeLabel = "Rate-Limit Mark (Type 12)";
      parked = true;
      fields = { kind: kind, version: 0, txType: 12, propertyId: prop12, cap: cap12, windowBlocks: win12, removalDelay: del12 };
      payloadSlices.push(
        makeSlice("Property ID", "prop", base, raw, 4, 4, String(prop12), "Non-zero u32be property ID (e.g., 31 = USDT)."),
        makeSlice("Cap", "amount", base, raw, 8, 8, cap12.toString() + " (" + formatUnits8(cap12) + ")", "Exact u64be per-window spending cap (1..=i64::MAX)."),
        makeSlice("Window", "window", base, raw, 16, 4, String(win12) + " blocks", "u32be rolling rate-limit window."),
        makeSlice("Removal delay", "addr", base, raw, 20, 4, String(del12) + " blocks", "u32be delay required before a removal takes effect.")
      );
    } else if (version === 0 && txType === 14) {
      if (raw.length !== 8) {
        return { ok: false, error: "RateLimitRemove must be exactly 8 bytes, got " + raw.length + "." };
      }
      var prop14 = readU32BE(raw, 4);
      if (prop14 === 0) return { ok: false, error: "RateLimitRemove property_id must be non-zero." };
      kind = "rate_limit_remove";
      typeLabel = "Rate-Limit Remove (Type 14)";
      parked = true;
      fields = { kind: kind, version: 0, txType: 14, propertyId: prop14 };
      payloadSlices.push(
        makeSlice("Property ID", "prop", base, raw, 4, 4, String(prop14), "Non-zero u32be property ID whose rate limit removal is requested.")
      );
    } else if (raw.length > 4) {
      payloadSlices.push(
        makeSlice("Body", "addr", base, raw, 4, raw.length - 4, (raw.length - 4) + " bytes", "Opaque / non-preset Omni message body.")
      );
      fields = { kind: "unknown", version: version, txType: txType, bodyHex: bytesToHex(raw.slice(4)) };
    }

    return {
      ok: true,
      kind: kind,
      typeLabel: typeLabel,
      parked: parked,
      parkedNote: parked ? PARKED_NOTE : null,
      wasFramed: wasFramed,
      nonCanonicalPush: nonCanonicalPush,
      rawBytes: raw,
      rawHex: framed.rawHex,
      rawLength: raw.length,
      pushedLength: framed.pushedLength,
      scriptBytes: framed.scriptBytes,
      scriptHex: framed.scriptHex,
      scriptLength: framed.scriptLength,
      pushOpcodeLength: framed.pushOpcodeLength,
      fitsRelay: framed.fitsRelay,
      relayMargin: framed.relayMargin,
      maxRelayBytes: MAX_OP_RETURN_RELAY,
      fields: fields,
      slices: framed.framingSlices.concat(payloadSlices)
    };
  }

  /* ---------------- Tab 3: Class C Reference Output Router ---------------- */

  function isExodusOutput(out) {
    if (!out) return false;
    if (out.kind === "exodus") return true;
    var addr = String(out.address || "").trim();
    return addr === EXODUS_MAINNET || addr === EXODUS_TESTNET;
  }

  function selectReferenceOutput(outputs, options) {
    var opts = options || {};
    var changeReusesSender = Boolean(opts.changeReusesSender);
    var active = [];
    for (var i = 0; i < (outputs || []).length; i++) {
      var item = outputs[i];
      if (item && item.enabled !== false) {
        active.push({ index: i, out: item });
      }
    }

    // First pass: collect spendable non-Exodus candidates (matching omnicore.cpp:1017-1043).
    var candidates = [];
    for (var j = 0; j < active.length; j++) {
      var o = active[j].out;
      if (o.kind !== "op_return" && !isExodusOutput(o)) {
        candidates.push({ vout: j, out: o });
      }
    }

    var selectedVout = null;
    var skippedChangeVout = null;
    if (candidates.length === 1) {
      selectedVout = candidates[0].vout;
    } else if (candidates.length > 1) {
      var changeRemoved = false;
      for (var c = 0; c < candidates.length; c++) {
        var cand = candidates[c];
        if (changeReusesSender && cand.out.kind === "change" && !changeRemoved) {
          changeRemoved = true;
          skippedChangeVout = cand.vout;
        } else {
          selectedVout = cand.vout;
        }
      }
    }

    var indexed = [];
    var selected = null;
    var recipientVout = null;
    var changeVout = null;
    for (var k = 0; k < active.length; k++) {
      var out = active[k].out;
      var status = "superseded";
      if (out.kind === "op_return") status = "skipped_op_return";
      else if (isExodusOutput(out)) status = "skipped_exodus";
      else if (k === skippedChangeVout) status = "skipped_change_sender";
      else if (k === selectedVout) status = "selected";

      if (out.kind === "recipient" && recipientVout === null) recipientVout = k;
      if (out.kind === "change" && changeVout === null) changeVout = k;

      var row = {
        vout: k,
        sourceIndex: active[k].index,
        id: out.id,
        kind: out.kind,
        label: out.label,
        address: out.address,
        sats: out.sats,
        status: status
      };
      if (status === "selected") selected = row;
      indexed.push(row);
    }

    var misrouted = selected !== null && selected.kind !== "recipient";
    var warning = null;
    if (selected === null) {
      warning = "No spendable non-Exodus reference output present. Class C transaction has no recipient reference.";
    } else if (selected.kind === "change") {
      warning = "Silent misroute: BTC Change sits at vout " + selected.vout + " (above Recipient vout " +
        (recipientVout === null ? "none" : recipientVout) + "). omnicored selects the highest spendable non-Exodus output and routes tokens back to Change!";
    } else if (selected.kind !== "recipient") {
      warning = "Unexpected recipient: vout " + selected.vout + " (" + selected.label + ") outranks Recipient.";
    }

    return {
      indexedOutputs: indexed,
      selected: selected,
      recipientVout: recipientVout,
      changeVout: changeVout,
      misrouted: misrouted,
      warning: warning,
      changeReusesSender: changeReusesSender
    };
  }

  /* ---------------- Browser UI Wiring ---------------- */

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = text;
    return node;
  }

  function clearAndAppend(parent, children) {
    if (!parent) return;
    while (parent.firstChild) parent.removeChild(parent.firstChild);
    for (var i = 0; i < children.length; i++) {
      if (children[i]) parent.appendChild(children[i]);
    }
  }

  function copyWithFeedback(text, btn) {
    function flash() {
      var prev = btn.dataset.origLabel || btn.textContent;
      btn.dataset.origLabel = prev;
      btn.textContent = "Copied";
      btn.classList.add("is-copied");
      clearTimeout(btn._labCopyTimer);
      btn._labCopyTimer = setTimeout(function () {
        btn.textContent = prev;
        btn.classList.remove("is-copied");
      }, 1500);
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(flash, function () { fallbackCopy(text, flash); });
    } else {
      fallbackCopy(text, flash);
    }
  }

  function fallbackCopy(text, done) {
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.className = "lab-copy-buf";
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand("copy");
      done();
    } catch (e) {}
    document.body.removeChild(ta);
  }

  function readCssToken(name, fallback) {
    try {
      var v = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
      return v || fallback;
    } catch (e) {
      return fallback;
    }
  }

  function drawBudgetCanvas(canvas, result) {
    if (!canvas || !canvas.getContext) return;
    var ctx = canvas.getContext("2d");
    if (!ctx) return;
    var rect = canvas.getBoundingClientRect();
    var cssW = rect.width > 120 ? Math.floor(rect.width) : 640;
    var cssH = 44;
    var dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = cssW * dpr;
    canvas.height = cssH * dpr;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    var bgTrack = readCssToken("--sheet-2", "#eef2f6");
    var line = readCssToken("--line-strong", "#b6c8d7");
    var ink = readCssToken("--ink", "#0b1926");
    var muted = readCssToken("--muted", "#4b6174");
    var cOk = readCssToken("--ok", "#127051");
    var cWarn = readCssToken("--lab-warn", "#b45309");
    var cErr = readCssToken("--lab-err", "#b91c1c");
    var cFrame = readCssToken("--lab-s-frame", "#64748b");
    var cMarker = readCssToken("--lab-s-marker", "#0284c7");

    var scriptLen = result && result.ok ? result.scriptLength : 0;
    var maxBar = Math.max(MAX_OP_RETURN_RELAY + 17, scriptLen + 6);
    var padX = 2;
    var barY = 8;
    var barH = 18;
    var trackW = cssW - padX * 2;

    ctx.clearRect(0, 0, cssW, cssH);
    ctx.fillStyle = bgTrack;
    ctx.fillRect(padX, barY, trackW, barH);
    ctx.strokeStyle = line;
    ctx.lineWidth = 1;
    ctx.strokeRect(padX + 0.5, barY + 0.5, trackW - 1, barH - 1);

    if (result && result.ok) {
      var frameLen = 1 + result.pushOpcodeLength;
      var markerLen = 4;
      var rawLen = result.rawLength;
      var pxPerByte = trackW / maxBar;
      var x = padX + 1;

      var fillMain = result.scriptLength > MAX_OP_RETURN_RELAY
        ? cErr
        : (result.scriptLength >= 75 ? cWarn : cOk);

      var wFrame = Math.max(2, frameLen * pxPerByte);
      ctx.fillStyle = cFrame;
      ctx.fillRect(x, barY + 1, wFrame, barH - 2);
      x += wFrame;

      var wMarker = Math.max(2, markerLen * pxPerByte);
      ctx.fillStyle = cMarker;
      ctx.fillRect(x, barY + 1, wMarker, barH - 2);
      x += wMarker;

      var wRaw = Math.max(0, Math.min(padX + trackW - 1 - x, rawLen * pxPerByte));
      ctx.fillStyle = fillMain;
      ctx.fillRect(x, barY + 1, wRaw, barH - 2);

      // Mark 77 B direct-push ceiling and 83 B MAX_OP_RETURN_RELAY line.
      var ceil77 = padX + 77 * pxPerByte;
      ctx.strokeStyle = muted;
      ctx.setLineDash([3, 2]);
      ctx.beginPath();
      ctx.moveTo(ceil77, barY - 2);
      ctx.lineTo(ceil77, barY + barH + 3);
      ctx.stroke();

      var ceil83 = padX + MAX_OP_RETURN_RELAY * pxPerByte;
      ctx.strokeStyle = result.fitsRelay ? ink : cErr;
      ctx.setLineDash([]);
      ctx.lineWidth = 2;
      ctx.beginPath();
      ctx.moveTo(ceil83, barY - 4);
      ctx.lineTo(ceil83, barY + barH + 4);
      ctx.stroke();

      ctx.font = "600 10px ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.fillStyle = muted;
      ctx.textAlign = "left";
      ctx.fillText("0 B", padX, barY + barH + 14);
      ctx.textAlign = "center";
      ctx.fillText("75B push", Math.min(cssW - 96, Math.max(52, ceil77 - 16)), barY + barH + 14);
      ctx.fillStyle = result.fitsRelay ? ink : cErr;
      ctx.fillText("83B relay", Math.min(cssW - 34, ceil83 + 12), barY + barH + 14);
    }
  }

  function initLabUI() {
    var app = document.getElementById("wire-lab-app");
    if (!app) return;

    /* ---- Tab Navigation ---- */
    var tabButtons = Array.prototype.slice.call(document.querySelectorAll("[data-lab-tab]"));
    var tabPanels = Array.prototype.slice.call(document.querySelectorAll("[data-lab-panel]"));
    var activeWireResult = null;
    var budgetCanvas = document.getElementById("wire-budget-canvas");

    function setActiveTab(name) {
      for (var i = 0; i < tabButtons.length; i++) {
        var on = tabButtons[i].getAttribute("data-lab-tab") === name;
        tabButtons[i].setAttribute("aria-selected", on ? "true" : "false");
        tabButtons[i].setAttribute("tabindex", on ? "0" : "-1");
      }
      for (var j = 0; j < tabPanels.length; j++) {
        var match = tabPanels[j].getAttribute("data-lab-panel") === name;
        tabPanels[j].hidden = !match;
      }
      if (name === "wire" && activeWireResult) {
        drawBudgetCanvas(budgetCanvas, activeWireResult);
      }
    }

    for (var ti = 0; ti < tabButtons.length; ti++) {
      (function (btn) {
        btn.addEventListener("click", function () {
          setActiveTab(btn.getAttribute("data-lab-tab"));
        });
      })(tabButtons[ti]);
    }

    /* ---- Tab 1: Unified msc1 Inspector & Bit-Flip Lab ---- */
    var addrInput = document.getElementById("msc1-input");
    var addrStatus = document.getElementById("msc1-status");
    var addrSummary = document.getElementById("msc1-summary");
    var addrMatrix = document.getElementById("msc1-matrix");
    var addrResetBtn = document.getElementById("msc1-reset");
    var addrCopyBtn = document.getElementById("msc1-copy");
    var addrLinkBtn = document.getElementById("msc1-copy-link");
    var addrBase = UNIFIED_GOLDEN_VECTORS.V0_MAINNET.address;
    var addrMutatedSet = {};

    function renderAddrResult() {
      var val = addrInput.value;
      var res = decodeUnifiedAddress(val);
      addrStatus.className = "lab-banner " + (res.ok ? "is-ok" : "is-err");
      var statusParts = [];
      if (res.ok) {
        statusParts.push(el("strong", "", "VALID BIP-350 BECH32M · " + res.networkLabel + " · " + res.versionLabel));
        statusParts.push(el("span", "", val.length + " chars · payload " + res.payloadBytes.length + " B · polymod " + hexToU32Hex(res.polymod) + " · padding " + res.paddingBits + " zero bit(s)."));
      } else {
        statusParts.push(el("strong", "", "REJECTED · " + res.code));
        statusParts.push(el("span", "", res.error + (res.detail ? " " + res.detail : "")));
      }
      clearAndAppend(addrStatus, statusParts);

      // Summary fields.
      var rows = [];
      if (res.ok) {
        rows.push(kvCard("Network / HRP", res.networkLabel + " (" + res.hrp + "1)"));
        rows.push(kvCard("Version", res.version === 0 ? "0x00 (v0 · 33 B)" : "0x01 (v1 · 66 B)"));
        rows.push(kvCard("Checksum (6c)", res.checksumStr + " · OK"));
        rows.push(kvCard("pk_hash (32 B)", res.pkHashHex));
        var limbsBox = el("div", "lab-kv lab-kv-wide");
        limbsBox.appendChild(el("span", "lab-kv-k", "BabyBear pk_hash limbs (8 x u32be, each < 0x78000001)"));
        var limbGrid = el("div", "lab-limb-grid");
        for (var l = 0; l < res.limbs.length; l++) {
          limbGrid.appendChild(el("code", "lab-limb-chip", "[" + l + "] " + res.limbs[l] + " (" + hexToU32Hex(res.limbs[l]) + ")"));
        }
        limbsBox.appendChild(limbGrid);
        rows.push(limbsBox);
        if (res.version === 1) {
          rows.push(kvCard("mcqr_scheme", res.mcqrSchemeHex + " · " + res.mcqrSchemeName));
          rows.push(kvCard("mcqr_pq_root (32 B)", res.mcqrPqRootHex));
        }
      } else {
        rows.push(kvCard("Error Code", res.code));
        rows.push(kvCard("Input Length", String(val.length) + " chars (bounds 63..=128)"));
        if (res.polymod !== undefined) {
          rows.push(kvCard("Polymod", hexToU32Hex(res.polymod) + " (want 0x2bc830a3)"));
        }
      }
      clearAndAppend(addrSummary, rows);

      // Click-any-character Mutation Matrix.
      var roles = res.charRoles || classifyCharRoles(val);
      var matrixNodes = [];
      for (var i = 0; i < val.length; i++) {
        (function (idx, ch, role) {
          var cls = "lab-char role-" + role + (addrMutatedSet[idx] ? " is-flipped" : "");
          if (!res.ok && res.charIndex === idx) cls += " is-bad-char";
          var b = el("button", cls, ch);
          b.type = "button";
          b.setAttribute("aria-label", "Flip char " + idx + " (" + ch + ", " + role + ")");
          b.title = "idx " + idx + " · " + role + " — click to mutate";
          b.addEventListener("click", function () {
            addrInput.value = flipBech32CharAt(addrInput.value, idx);
            addrMutatedSet[idx] = (addrInput.value[idx] !== addrBase[idx]);
            renderAddrResult();
          });
          matrixNodes.push(b);
        })(i, val[i], roles[i] || "data");
      }
      clearAndAppend(addrMatrix, matrixNodes);
    }

    function kvCard(key, value) {
      var box = el("div", "lab-kv");
      box.appendChild(el("span", "lab-kv-k", key));
      box.appendChild(el("code", "lab-kv-v", value));
      return box;
    }

    function loadAddrPreset(address) {
      addrBase = address;
      addrMutatedSet = {};
      addrInput.value = address;
      renderAddrResult();
    }

    var addrPresetBtns = document.querySelectorAll("[data-addr-preset]");
    for (var ap = 0; ap < addrPresetBtns.length; ap++) {
      (function (btn) {
        btn.addEventListener("click", function () {
          var key = btn.getAttribute("data-addr-preset");
          if (UNIFIED_GOLDEN_VECTORS[key]) {
            loadAddrPreset(UNIFIED_GOLDEN_VECTORS[key].address);
          }
        });
      })(addrPresetBtns[ap]);
    }

    addrInput.addEventListener("input", function () {
      addrMutatedSet = {};
      renderAddrResult();
    });
    addrResetBtn.addEventListener("click", function () {
      loadAddrPreset(addrBase);
    });
    addrCopyBtn.addEventListener("click", function () {
      copyWithFeedback(addrInput.value, addrCopyBtn);
    });
    addrLinkBtn.addEventListener("click", function () {
      var url = location.origin + location.pathname + "#addr=" + encodeURIComponent(addrInput.value);
      copyWithFeedback(url, addrLinkBtn);
    });

    /* Custom msc1 Encoder */
    var encNet = document.getElementById("enc-net");
    var encVer = document.getElementById("enc-ver");
    var encLimbs = document.getElementById("enc-limbs");
    var encV1Wrap = document.getElementById("enc-v1-wrap");
    var encScheme = document.getElementById("enc-scheme");
    var encRoot = document.getElementById("enc-root");
    var encOut = document.getElementById("enc-status");
    var encBtn = document.getElementById("enc-build");

    function syncEncVersion() {
      encV1Wrap.hidden = encVer.value !== "1";
    }
    encVer.addEventListener("change", syncEncVersion);
    syncEncVersion();

    encBtn.addEventListener("click", function () {
      var raw = encLimbs.value.trim();
      var opts = { network: encNet.value, version: Number(encVer.value) };
      if (raw.indexOf(",") !== -1 || raw.indexOf(" ") !== -1) {
        opts.limbs = raw.split(/[\s,]+/).filter(Boolean);
      } else {
        opts.pkHashHex = raw;
      }
      if (opts.version === 1) {
        opts.mcqrScheme = Number(encScheme.value);
        opts.mcqrPqRootHex = encRoot.value.trim();
      }
      var res = encodeUnifiedAddress(opts);
      if (res.ok) {
        encOut.className = "lab-banner msc-facts-spaced is-ok";
        clearAndAppend(encOut, [
          el("strong", "", "Encoded " + res.address.length + "c canonical address"),
          el("span", "", res.address)
        ]);
        loadAddrPreset(res.address);
      } else {
        encOut.className = "lab-banner msc-facts-spaced is-err";
        clearAndAppend(encOut, [
          el("strong", "", "Encoder refused · " + res.code),
          el("span", "", res.error)
        ]);
      }
    });

    /* ---- Tab 2: Class C OP_RETURN Builder & Disassembler ---- */
    var wireKind = document.getElementById("wire-kind");
    var wireFieldsWrap = document.getElementById("wire-fields");
    var wireHexInput = document.getElementById("wire-hex-input");
    var wireStatus = document.getElementById("wire-status");
    var wireSlices = document.getElementById("wire-slices");
    var wireSliceDetail = document.getElementById("wire-slice-detail");
    var wireScriptOut = document.getElementById("wire-script-out");
    var wireRawOut = document.getElementById("wire-raw-out");
    var wireBudgetText = document.getElementById("wire-budget-text");
    var wireCopyHexBtn = document.getElementById("wire-copy-hex");
    var wireCopyScriptBtn = document.getElementById("wire-copy-script");
    var wireCopyLinkBtn = document.getElementById("wire-copy-link");

    var formState = {
      propertyId: "1",
      amount: "100000000",
      windowBlocks: "144",
      removalDelay: "1008",
      cap: "100000000",
      subaction10: "2",
      flags10: "0",
      subaction11: "2",
      addressBytesHex: "00946cb2e08075bcbaf157e47bcb67eb2b2339d242",
      displayTxidHex: "1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100",
      stmOutputs: [{ vout: "1", amount: "100000000" }]
    };

    function syncFormFromDecoded(res) {
      if (!res || !res.ok || !res.fields || res.kind === "unknown") return;
      var f = res.fields;
      wireKind.value = res.kind;
      if (f.propertyId !== undefined) formState.propertyId = String(f.propertyId);
      if (f.amount !== undefined) formState.amount = f.amount.toString();
      if (f.windowBlocks !== undefined) formState.windowBlocks = String(f.windowBlocks);
      if (f.removalDelay !== undefined) formState.removalDelay = String(f.removalDelay);
      if (f.cap !== undefined) formState.cap = f.cap.toString();
      if (res.kind === "savings_mark") {
        formState.subaction10 = String(f.subaction);
        formState.flags10 = String(f.flags);
      }
      if (res.kind === "savings_compromised") {
        formState.subaction11 = String(f.subaction);
        if (f.addressBytesHex) formState.addressBytesHex = f.addressBytesHex;
        if (f.displayTxidHex) formState.displayTxidHex = f.displayTxidHex;
      }
      if (res.kind === "send_to_many") {
        formState.stmOutputs = f.outputs.map(function (o) {
          return { vout: String(o.vout), amount: o.amount.toString() };
        });
      }
    }

    function buildSpecFromForm() {
      var k = wireKind.value;
      if (k === "simple_send_v0") return { kind: k, propertyId: formState.propertyId, amount: formState.amount };
      if (k === "simple_send_v1") return { kind: k, propertyId: formState.propertyId, amount: formState.amount, windowBlocks: formState.windowBlocks };
      if (k === "send_to_many") return { kind: k, propertyId: formState.propertyId, outputs: formState.stmOutputs };
      if (k === "savings_mark") return { kind: k, subaction: formState.subaction10, windowBlocks: formState.windowBlocks, flags: formState.flags10 };
      if (k === "savings_compromised") {
        return {
          kind: k,
          subaction: formState.subaction11,
          addressBytesHex: formState.addressBytesHex,
          displayTxidHex: formState.displayTxidHex
        };
      }
      if (k === "rate_limit_mark") {
        return { kind: k, propertyId: formState.propertyId, cap: formState.cap, windowBlocks: formState.windowBlocks, removalDelay: formState.removalDelay };
      }
      return { kind: "rate_limit_remove", propertyId: formState.propertyId };
    }

    function makeField(labelText, key, value, placeholder) {
      var wrap = el("label", "lab-field");
      wrap.appendChild(el("span", "lab-field-label", labelText));
      var input = document.createElement("input");
      input.type = "text";
      input.className = "lab-input";
      input.value = value;
      if (placeholder) input.placeholder = placeholder;
      input.addEventListener("input", function () {
        formState[key] = input.value;
        applyFromForm();
      });
      wrap.appendChild(input);
      return wrap;
    }

    function makeSelectField(labelText, key, value, options) {
      var wrap = el("label", "lab-field");
      wrap.appendChild(el("span", "lab-field-label", labelText));
      var sel = document.createElement("select");
      sel.className = "lab-input";
      for (var i = 0; i < options.length; i++) {
        var opt = document.createElement("option");
        opt.value = options[i].value;
        opt.textContent = options[i].label;
        if (options[i].value === value) opt.selected = true;
        sel.appendChild(opt);
      }
      sel.addEventListener("change", function () {
        formState[key] = sel.value;
        renderWireForm();
        applyFromForm();
      });
      wrap.appendChild(sel);
      return wrap;
    }

    function renderWireForm() {
      var k = wireKind.value;
      var nodes = [];
      if (k === "simple_send_v0") {
        nodes.push(makeField("property_id (u32)", "propertyId", formState.propertyId, "1"));
        nodes.push(makeField("amount (u64 base units, BigInt)", "amount", formState.amount, "100000000"));
      } else if (k === "simple_send_v1") {
        nodes.push(makeField("property_id (u32, non-zero)", "propertyId", formState.propertyId, "1"));
        nodes.push(makeField("amount (1..=i64::MAX)", "amount", formState.amount, "50000000"));
        nodes.push(makeField("window_blocks (u32, non-zero)", "windowBlocks", formState.windowBlocks, "6"));
      } else if (k === "send_to_many") {
        nodes.push(makeField("property_id (u32)", "propertyId", formState.propertyId, "1"));
        var stmBox = el("div", "lab-stm-box");
        var stmHead = el("div", "lab-stm-head");
        stmHead.appendChild(el("span", "lab-field-label", "Entries (" + formState.stmOutputs.length + " · 9 B each)"));
        var addBtn = el("button", "lab-mini-btn", "+ Add entry");
        addBtn.type = "button";
        addBtn.addEventListener("click", function () {
          var nextVout = formState.stmOutputs.length + 1;
          formState.stmOutputs.push({ vout: String(Math.min(255, nextVout)), amount: "100000000" });
          renderWireForm();
          applyFromForm();
        });
        stmHead.appendChild(addBtn);
        stmBox.appendChild(stmHead);
        for (var i = 0; i < formState.stmOutputs.length; i++) {
          (function (idx) {
            var row = el("div", "lab-stm-row");
            var vIn = document.createElement("input");
            vIn.type = "text";
            vIn.className = "lab-input";
            vIn.setAttribute("aria-label", "Entry " + idx + " vout");
            vIn.value = formState.stmOutputs[idx].vout;
            vIn.addEventListener("input", function () {
              formState.stmOutputs[idx].vout = vIn.value;
              applyFromForm();
            });
            var aIn = document.createElement("input");
            aIn.type = "text";
            aIn.className = "lab-input";
            aIn.setAttribute("aria-label", "Entry " + idx + " amount");
            aIn.value = formState.stmOutputs[idx].amount;
            aIn.addEventListener("input", function () {
              formState.stmOutputs[idx].amount = aIn.value;
              applyFromForm();
            });
            var rmBtn = el("button", "lab-mini-btn", "Remove");
            rmBtn.type = "button";
            rmBtn.addEventListener("click", function () {
              formState.stmOutputs.splice(idx, 1);
              renderWireForm();
              applyFromForm();
            });
            row.appendChild(vIn);
            row.appendChild(aIn);
            row.appendChild(rmBtn);
            stmBox.appendChild(row);
          })(i);
        }
        nodes.push(stmBox);
      } else if (k === "savings_mark") {
        nodes.push(makeSelectField("subaction (u8)", "subaction10", formState.subaction10, [
          { value: "1", label: "1 · SetOrTighten" },
          { value: "2", label: "2 · RequestChangeOrRemove" },
          { value: "3", label: "3 · CancelPendingChange" }
        ]));
        nodes.push(makeField("window_blocks (u32)", "windowBlocks", formState.windowBlocks, "144"));
        nodes.push(makeField("flags (must be 0)", "flags10", formState.flags10, "0"));
      } else if (k === "savings_compromised") {
        nodes.push(makeSelectField("subaction (u8)", "subaction11", formState.subaction11, [
          { value: "1", label: "1 · ClawbackSend (37 B)" },
          { value: "2", label: "2 · CompromisedSweep (26 B / 38 B)" },
          { value: "3", label: "3 · EarlyFinalize (37 B)" }
        ]));
        if (formState.subaction11 === "2") {
          nodes.push(makeField("address_bytes hex (21 B or 33 B)", "addressBytesHex", formState.addressBytesHex, "00946cb2..."));
        } else {
          nodes.push(makeField("RPC display txid hex (auto-reversed on wire)", "displayTxidHex", formState.displayTxidHex, "64 hex chars"));
        }
      } else if (k === "rate_limit_mark") {
        nodes.push(makeField("property_id (u32, non-zero)", "propertyId", formState.propertyId, "31"));
        nodes.push(makeField("cap (1..=i64::MAX)", "cap", formState.cap, "100000000"));
        nodes.push(makeField("window_blocks (u32, non-zero)", "windowBlocks", formState.windowBlocks, "144"));
        nodes.push(makeField("removal_delay (u32, non-zero)", "removalDelay", formState.removalDelay, "1008"));
      } else {
        nodes.push(makeField("property_id (u32, non-zero)", "propertyId", formState.propertyId, "31"));
      }
      clearAndAppend(wireFieldsWrap, nodes);
    }

    function renderWireResult(res) {
      activeWireResult = res;
      if (!res.ok) {
        wireStatus.className = "lab-banner is-err";
        clearAndAppend(wireStatus, [
          el("strong", "", "INVALID PAYLOAD"),
          el("span", "", res.error)
        ]);
        clearAndAppend(wireSlices, []);
        wireSliceDetail.textContent = "Fix the input field or hex string to inspect byte slices.";
        wireRawOut.textContent = "—";
        wireScriptOut.textContent = "—";
        wireBudgetText.className = "lab-budget-text is-err";
        wireBudgetText.textContent = "Budget unavailable — invalid payload.";
        drawBudgetCanvas(budgetCanvas, res);
        return;
      }

      var statusCls = res.fitsRelay ? (res.scriptLength >= 75 ? "is-warn" : "is-ok") : "is-err";
      wireStatus.className = "lab-banner " + statusCls;
      var statusChildren = [
        el("strong", "", res.typeLabel + (res.wasFramed ? " · unwrapped OP_RETURN" : "")),
        el("span", "", res.rawLength + " B raw · " + res.pushedLength + " B pushed · " + res.scriptLength + " / 83 B OP_RETURN script" + (res.fitsRelay ? " (FITS relay ceiling)" : " (EXCEEDS 83 B relay ceiling!)"))
      ];
      if (res.parked) {
        statusChildren.push(el("span", "lab-parked-note", PARKED_NOTE));
      }
      if (res.nonCanonicalPush) {
        statusChildren.push(el("span", "lab-parked-note", "Warning: input used a non-canonical push opcode; re-encoded canonically below."));
      }
      clearAndAppend(wireStatus, statusChildren);

      wireRawOut.textContent = res.rawHex;
      wireScriptOut.textContent = res.scriptHex;

      wireBudgetText.className = "lab-budget-text " + statusCls;
      if (res.fitsRelay) {
        wireBudgetText.textContent = res.scriptLength + " / 83 bytes (" + res.relayMargin + " B headroom remaining; " +
          (res.pushedLength <= 75 ? "direct push <= 75 B)" : "uses OP_PUSHDATA1 0x4c because pushed data = " + res.pushedLength + " B > 75 B)");
      } else {
        wireBudgetText.textContent = res.scriptLength + " / 83 bytes — EXCEEDS MAX_OP_RETURN_RELAY by " + (-res.relayMargin) + " B (pushed data = " + res.pushedLength + " B)";
      }

      var sliceNodes = [];
      for (var i = 0; i < res.slices.length; i++) {
        (function (s, idx) {
          var chip = el("button", "lab-slice role-" + s.role);
          chip.type = "button";
          chip.setAttribute("aria-pressed", idx === 0 ? "true" : "false");
          chip.appendChild(el("span", "lab-slice-name", s.name + " [" + s.offset + ".." + (s.offset + s.length - 1) + "]"));
          chip.appendChild(el("code", "lab-slice-hex", s.hex));
          chip.addEventListener("click", function () {
            var all = wireSlices.querySelectorAll(".lab-slice");
            for (var k = 0; k < all.length; k++) all[k].setAttribute("aria-pressed", "false");
            chip.setAttribute("aria-pressed", "true");
            clearAndAppend(wireSliceDetail, [
              el("strong", "", s.name + " · offset " + s.offset + " (" + s.length + " B)"),
              el("span", "", "Decoded: " + s.value + " — " + s.note)
            ]);
          });
          sliceNodes.push(chip);
        })(res.slices[i], i);
      }
      clearAndAppend(wireSlices, sliceNodes);
      if (res.slices.length > 0) {
        var s0 = res.slices[0];
        clearAndAppend(wireSliceDetail, [
          el("strong", "", s0.name + " · offset " + s0.offset + " (" + s0.length + " B)"),
          el("span", "", "Decoded: " + s0.value + " — " + s0.note)
        ]);
      }
      drawBudgetCanvas(budgetCanvas, res);
    }

    function applyFromForm() {
      var res = encodeClassCPayload(buildSpecFromForm());
      if (res.ok) wireHexInput.value = res.rawHex;
      renderWireResult(res);
    }

    function applyFromHex(hexStr, updateForm) {
      var res = decodeClassCPayload(hexStr);
      if (updateForm && res.ok && res.kind !== "unknown") {
        syncFormFromDecoded(res);
        renderWireForm();
      }
      renderWireResult(res);
    }

    wireKind.addEventListener("change", function () {
      renderWireForm();
      applyFromForm();
    });
    wireHexInput.addEventListener("input", function () {
      applyFromHex(wireHexInput.value, true);
    });

    var wirePresetBtns = document.querySelectorAll("[data-wire-preset]");
    for (var wp = 0; wp < wirePresetBtns.length; wp++) {
      (function (btn) {
        btn.addEventListener("click", function () {
          var id = btn.getAttribute("data-wire-preset");
          for (var i = 0; i < WIRE_GOLDEN_PRESETS.length; i++) {
            if (WIRE_GOLDEN_PRESETS[i].id === id) {
              wireHexInput.value = WIRE_GOLDEN_PRESETS[i].rawHex;
              applyFromHex(WIRE_GOLDEN_PRESETS[i].rawHex, true);
              break;
            }
          }
        });
      })(wirePresetBtns[wp]);
    }

    wireCopyHexBtn.addEventListener("click", function () {
      copyWithFeedback(wireRawOut.textContent || "", wireCopyHexBtn);
    });
    wireCopyScriptBtn.addEventListener("click", function () {
      copyWithFeedback(wireScriptOut.textContent || "", wireCopyScriptBtn);
    });
    wireCopyLinkBtn.addEventListener("click", function () {
      var url = location.origin + location.pathname + "#wire=" + encodeURIComponent(wireHexInput.value.trim());
      copyWithFeedback(url, wireCopyLinkBtn);
    });

    /* ---- Tab 3: Class C Reference Output Router ---- */
    var routerList = document.getElementById("router-outputs");
    var routerBanner = document.getElementById("router-banner");
    var routerToggleExodus = document.getElementById("router-toggle-exodus");
    var routerToggleChange = document.getElementById("router-toggle-change");
    var routerReuseSender = document.getElementById("router-reuse-sender");
    var routerPresetSafe = document.getElementById("router-preset-safe");
    var routerPresetBug = document.getElementById("router-preset-bug");

    var routerOutputs = [
      { id: "opret", kind: "op_return", label: "OP_RETURN \"omni\" payload", address: "NULL_DATA (unspendable)", sats: 0, enabled: true },
      { id: "change", kind: "change", label: "BTC Change (fresh HD address)", address: "bc1qchange0example0wallet0addr", sats: 145000, enabled: true },
      { id: "recipient", kind: "recipient", label: "Token Recipient", address: "bc1qrecip0target0mastercoin", sats: 546, enabled: true },
      { id: "exodus", kind: "exodus", label: "Exodus Address (always skipped)", address: EXODUS_MAINNET, sats: 546, enabled: true }
    ];

    function renderRouter() {
      var sim = selectReferenceOutput(routerOutputs, {
        changeReusesSender: routerReuseSender.checked
      });
      var hasExodus = false;
      var hasChange = false;
      for (var i = 0; i < routerOutputs.length; i++) {
        if (routerOutputs[i].kind === "exodus") hasExodus = routerOutputs[i].enabled;
        if (routerOutputs[i].kind === "change") hasChange = routerOutputs[i].enabled;
      }
      routerToggleExodus.textContent = hasExodus ? "Hide Exodus output" : "Show Exodus output";
      routerToggleChange.textContent = hasChange ? "Hide BTC Change output" : "Show BTC Change output";

      if (sim.misrouted || !sim.selected) {
        routerBanner.className = "lab-banner is-err";
        clearAndAppend(routerBanner, [
          el("strong", "", sim.selected ? "SILENT MISROUTE DETECTED — vout " + sim.selected.vout + " (" + sim.selected.label + ")" : "NO REFERENCE OUTPUT"),
          el("span", "", sim.warning)
        ]);
      } else {
        routerBanner.className = "lab-banner is-ok";
        clearAndAppend(routerBanner, [
          el("strong", "", "ROUTED CORRECTLY — vout " + sim.selected.vout + " (" + sim.selected.label + ")"),
          el("span", "", "omnicored skips OP_RETURN and Exodus, then picks the highest spendable vout.")
        ]);
      }

      var statusMap = {};
      for (var s = 0; s < sim.indexedOutputs.length; s++) {
        statusMap[sim.indexedOutputs[s].id] = sim.indexedOutputs[s];
      }

      var cards = [];
      for (var r = 0; r < routerOutputs.length; r++) {
        (function (idx, item) {
          if (!item.enabled) return;
          var info = statusMap[item.id];
          var cls = "lab-vout-row status-" + (info ? info.status : "superseded");
          if (info && info.status === "selected" && info.kind !== "recipient") {
            cls += " misroute";
          }
          var row = el("div", cls);
          var left = el("div", "lab-vout-main");
          var head = el("div", "lab-vout-head");
          head.appendChild(el("span", "lab-vout-idx", "vout " + info.vout));
          head.appendChild(el("strong", "", item.label));
          var badgeText = "SUPERSEDED";
          if (info.status === "selected") badgeText = info.kind === "recipient" ? "SELECTED RECIPIENT" : "MISROUTED HERE";
          else if (info.status === "skipped_op_return") badgeText = "SKIPPED · NULL_DATA";
          else if (info.status === "skipped_exodus") badgeText = "SKIPPED · EXODUS";
          else if (info.status === "skipped_change_sender") badgeText = "SKIPPED · 1ST SENDER";
          head.appendChild(el("span", "lab-vout-badge", badgeText));
          left.appendChild(head);
          left.appendChild(el("code", "lab-vout-addr", item.address + " · " + item.sats + " sats"));

          var ctrl = el("div", "lab-vout-ctrl");
          var upBtn = el("button", "lab-mini-btn", "Move Up");
          upBtn.type = "button";
          upBtn.disabled = findPrevEnabled(idx) === -1;
          upBtn.addEventListener("click", function () {
            var prev = findPrevEnabled(idx);
            if (prev !== -1) {
              var tmp = routerOutputs[prev];
              routerOutputs[prev] = routerOutputs[idx];
              routerOutputs[idx] = tmp;
              renderRouter();
            }
          });
          var dnBtn = el("button", "lab-mini-btn", "Move Down");
          dnBtn.type = "button";
          dnBtn.disabled = findNextEnabled(idx) === -1;
          dnBtn.addEventListener("click", function () {
            var next = findNextEnabled(idx);
            if (next !== -1) {
              var tmp = routerOutputs[next];
              routerOutputs[next] = routerOutputs[idx];
              routerOutputs[idx] = tmp;
              renderRouter();
            }
          });
          ctrl.appendChild(upBtn);
          ctrl.appendChild(dnBtn);
          row.appendChild(left);
          row.appendChild(ctrl);
          cards.push(row);
        })(r, routerOutputs[r]);
      }
      clearAndAppend(routerList, cards);
    }

    function findPrevEnabled(idx) {
      for (var i = idx - 1; i >= 0; i--) if (routerOutputs[i].enabled) return i;
      return -1;
    }

    function findNextEnabled(idx) {
      for (var i = idx + 1; i < routerOutputs.length; i++) if (routerOutputs[i].enabled) return i;
      return -1;
    }

    function setRouterOrder(ids) {
      var byId = {};
      for (var i = 0; i < routerOutputs.length; i++) byId[routerOutputs[i].id] = routerOutputs[i];
      var next = [];
      for (var j = 0; j < ids.length; j++) {
        if (byId[ids[j]]) {
          byId[ids[j]].enabled = true;
          next.push(byId[ids[j]]);
        }
      }
      routerOutputs = next;
      renderRouter();
    }

    routerToggleExodus.addEventListener("click", function () {
      for (var i = 0; i < routerOutputs.length; i++) {
        if (routerOutputs[i].kind === "exodus") routerOutputs[i].enabled = !routerOutputs[i].enabled;
      }
      renderRouter();
    });
    routerToggleChange.addEventListener("click", function () {
      for (var i = 0; i < routerOutputs.length; i++) {
        if (routerOutputs[i].kind === "change") routerOutputs[i].enabled = !routerOutputs[i].enabled;
      }
      renderRouter();
    });
    routerReuseSender.addEventListener("change", renderRouter);
    routerPresetSafe.addEventListener("click", function () {
      routerReuseSender.checked = false;
      setRouterOrder(["opret", "change", "recipient", "exodus"]);
    });
    routerPresetBug.addEventListener("click", function () {
      routerReuseSender.checked = false;
      setRouterOrder(["opret", "recipient", "change", "exodus"]);
    });

    /* ---- Deep-link Hydration & Initial Render ---- */
    var initialTab = "msc1";
    var initialAddr = UNIFIED_GOLDEN_VECTORS.V0_MAINNET.address;
    var initialWire = WIRE_GOLDEN_PRESETS[0].rawHex;

    if (location.hash && location.hash.length > 1) {
      var rawHash = location.hash.slice(1);
      var eq = rawHash.indexOf("=");
      if (eq > 0) {
        var hk = rawHash.slice(0, eq);
        var hv = rawHash.slice(eq + 1);
        try { hv = decodeURIComponent(hv); } catch (e) {}
        if (hk === "addr" && hv.length <= MAX_HASH_ADDR_LEN) {
          initialAddr = hv;
          initialTab = "msc1";
        } else if (hk === "wire" && hv.length <= MAX_HASH_WIRE_LEN && /^[0-9a-fA-F\s]+$/.test(hv)) {
          initialWire = hv;
          initialTab = "wire";
        }
      }
    }

    loadAddrPreset(initialAddr);
    wireHexInput.value = initialWire;
    applyFromHex(initialWire, true);
    renderRouter();
    setActiveTab(initialTab);

    window.addEventListener("resize", function () {
      if (activeWireResult) drawBudgetCanvas(budgetCanvas, activeWireResult);
    });
    var themeBtn = document.getElementById("btn-theme");
    if (themeBtn) {
      themeBtn.addEventListener("click", function () {
        setTimeout(function () {
          if (activeWireResult) drawBudgetCanvas(budgetCanvas, activeWireResult);
        }, 40);
      });
    }
  }

  var api = {
    BECH32_CHARSET: BECH32_CHARSET,
    BECH32M_CONST: BECH32M_CONST,
    BABY_BEAR_P: BABY_BEAR_P,
    MAX_OP_RETURN_RELAY: MAX_OP_RETURN_RELAY,
    OMNI_MARKER_HEX: OMNI_MARKER_HEX,
    EXODUS_MAINNET: EXODUS_MAINNET,
    EXODUS_TESTNET: EXODUS_TESTNET,
    UNIFIED_GOLDEN_VECTORS: UNIFIED_GOLDEN_VECTORS,
    WIRE_GOLDEN_PRESETS: WIRE_GOLDEN_PRESETS,
    MCQR_SCHEMES: MCQR_SCHEMES,
    PARKED_NOTE: PARKED_NOTE,
    bytesToHex: bytesToHex,
    hexToBytes: hexToBytes,
    reverseHexBytes: reverseHexBytes,
    convertBits8To5: convertBits8To5,
    convertBits5To8: convertBits5To8,
    bech32Polymod: bech32Polymod,
    encodeUnifiedAddress: encodeUnifiedAddress,
    decodeUnifiedAddress: decodeUnifiedAddress,
    decodeUnifiedAddressFor: decodeUnifiedAddressFor,
    flipBech32CharAt: flipBech32CharAt,
    frameClassCOpReturn: frameClassCOpReturn,
    unwrapClassCOpReturn: unwrapClassCOpReturn,
    encodeClassCPayload: encodeClassCPayload,
    decodeClassCPayload: decodeClassCPayload,
    selectReferenceOutput: selectReferenceOutput
  };

  root.MastercoinWireLab = api;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
  if (typeof document !== "undefined") {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", initLabUI);
    } else {
      initLabUI();
    }
  }
})(typeof globalThis !== "undefined" ? globalThis : this);
