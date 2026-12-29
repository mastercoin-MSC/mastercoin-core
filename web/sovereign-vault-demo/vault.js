/* Sovereign Vault demo crypto — classic script, zero build step.
 * Pure-JS SHA-256 + RFC 9162 (Ductor DCAN v1) with WebCrypto AES-256-GCM.
 * Raw record fields never leave this page.
 */
(function (root) {
  "use strict";

  const DOMAIN = "mastercoin-sovereign-vault/v1";
  const LEAF_DOMAIN = "mastercoin-sovereign-vault/v1\x00attr\x00";
  const MERKLE_LEAF_PREFIX = "\x00sj-chain-hash-v1\n";
  const MAX_WINDOW = 50000;
  const te = new TextEncoder();

  const RECORD_TEMPLATES = {
    property_deed: [
      ["record_kind", "property_deed"],
      ["parcel_ref", "demo-parcel-1042"],
      ["jurisdiction", "demo-county"],
      ["owner_verified", "true"],
    ],
    medical_directive: [
      ["record_kind", "medical_directive"],
      ["directive_ref", "demo-directive-88"],
      ["witness_count", "2"],
      ["owner_verified", "true"],
    ],
    insurance_policy: [
      ["record_kind", "insurance_policy"],
      ["policy_ref", "demo-policy-551"],
      ["coverage_tier", "gold"],
      ["policy_active", "true"],
    ],
  };

  function bytesToHex(bytes) {
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function hexToBytes(hex) {
    const clean = String(hex || "").trim().toLowerCase().replace(/^0x/, "");
    if (!clean || clean.length % 2 !== 0 || !/^[0-9a-f]+$/.test(clean)) {
      throw new Error("invalid hex");
    }
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i++) {
      out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  function concatBytes(parts) {
    let n = 0;
    for (const p of parts) n += p.length;
    const out = new Uint8Array(n);
    let o = 0;
    for (const p of parts) {
      out.set(p, o);
      o += p.length;
    }
    return out;
  }

  function u32be(n) {
    return new Uint8Array([(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]);
  }

  function u64be(n) {
    const v = BigInt(n);
    const out = new Uint8Array(8);
    for (let i = 7; i >= 0; i--) {
      out[i] = Number((v >> BigInt((7 - i) * 8)) & 0xffn);
    }
    return out;
  }

  function rotr(x, n) {
    return (x >>> n) | (x << (32 - n));
  }

  function sha256Bytes(data) {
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
    const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
    const bitLen = bytes.length * 8;
    const withPad = new Uint8Array(((bytes.length + 9 + 63) >> 6) << 6);
    withPad.set(bytes);
    withPad[bytes.length] = 0x80;
    const view = new DataView(withPad.buffer);
    view.setUint32(withPad.length - 4, bitLen >>> 0, false);
    view.setUint32(withPad.length - 8, Math.floor(bitLen / 0x100000000), false);

    let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
    let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
    const w = new Uint32Array(64);
    for (let i = 0; i < withPad.length; i += 64) {
      for (let t = 0; t < 16; t++) w[t] = view.getUint32(i + t * 4, false);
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
    ov.setUint32(0, h0, false); ov.setUint32(4, h1, false);
    ov.setUint32(8, h2, false); ov.setUint32(12, h3, false);
    ov.setUint32(16, h4, false); ov.setUint32(20, h5, false);
    ov.setUint32(24, h6, false); ov.setUint32(28, h7, false);
    return out;
  }

  function sha256Hex(data) {
    return bytesToHex(sha256Bytes(typeof data === "string" ? te.encode(data) : data));
  }

  function isCanonicalHex64(s) {
    return typeof s === "string" && /^[0-9a-f]{64}$/.test(s);
  }

  function ductorMerkleSplit(count) {
    if (count < 2) throw new Error("split requires count >= 2");
    let bitLen = 0;
    let n = count - 1;
    while (n > 0) {
      bitLen += 1;
      n >>= 1;
    }
    return 1 << (bitLen - 1);
  }

  function ductorMerkleLeaf(chainHash) {
    if (!isCanonicalHex64(chainHash)) {
      throw new Error("chain_hash must be 64 lowercase hex characters");
    }
    return sha256Bytes(concatBytes([te.encode(MERKLE_LEAF_PREFIX), te.encode(chainHash)]));
  }

  function ductorMerkleNode(left, right) {
    return sha256Bytes(concatBytes([new Uint8Array([0x01]), left, right]));
  }

  function merkleRootFromLeaves(leaves) {
    if (leaves.length === 1) return leaves[0];
    const k = ductorMerkleSplit(leaves.length);
    return ductorMerkleNode(
      merkleRootFromLeaves(leaves.slice(0, k)),
      merkleRootFromLeaves(leaves.slice(k))
    );
  }

  function merklePathFromLeaves(leaves, index) {
    if (leaves.length === 1) return [];
    const k = ductorMerkleSplit(leaves.length);
    if (index < k) {
      const p = merklePathFromLeaves(leaves.slice(0, k), index);
      p.push(bytesToHex(merkleRootFromLeaves(leaves.slice(k))));
      return p;
    }
    const p = merklePathFromLeaves(leaves.slice(k), index - k);
    p.push(bytesToHex(merkleRootFromLeaves(leaves.slice(0, k))));
    return p;
  }

  function merklePathRoot(index, count, leaf, path) {
    if (count === 0 || count > MAX_WINDOW) throw new Error("invalid witness window count");
    if (index >= count) throw new Error("leaf is outside the witness window");
    if (count === 1 && path.length === 0) return leaf;
    if (count === 1 || path.length === 0) throw new Error("invalid receipt Merkle path length");
    const last = path.length - 1;
    const sibHex = path[last];
    if (!isCanonicalHex64(sibHex)) throw new Error("invalid receipt Merkle sibling hash");
    const sibling = hexToBytes(sibHex);
    const k = ductorMerkleSplit(count);
    if (index < k) {
      const inner = merklePathRoot(index, k, leaf, path.slice(0, last));
      return ductorMerkleNode(inner, sibling);
    }
    const inner = merklePathRoot(index - k, count - k, leaf, path.slice(0, last));
    return ductorMerkleNode(sibling, inner);
  }

  function profileDigest(domain) {
    return sha256Bytes(te.encode(domain)).subarray(0, 16);
  }

  function saltedChainHash(index, salt, name, value) {
    const nameBytes = te.encode(name);
    const valueBytes = te.encode(value);
    return sha256Hex(concatBytes([
      te.encode(LEAF_DOMAIN),
      u32be(index),
      salt,
      u32be(nameBytes.length),
      nameBytes,
      u32be(valueBytes.length),
      valueBytes,
    ]));
  }

  function encodeDcan(anchor) {
    const out = new Uint8Array(65);
    out.set([0x44, 0x43, 0x41, 0x4e, 0x01], 0);
    out.set(u64be(anchor.epochSeq), 5);
    out.set(u32be(anchor.entryCount), 13);
    out.set(anchor.merkleRoot, 17);
    out.set(anchor.profileDigest, 49);
    return out;
  }

  function decodeDcan(bytes) {
    if (bytes.length !== 65) throw new Error("expected 65-byte DCAN payload");
    if (bytes[0] !== 0x44 || bytes[1] !== 0x43 || bytes[2] !== 0x41 || bytes[3] !== 0x4e) {
      throw new Error("invalid DCAN magic");
    }
    if (bytes[4] !== 1) throw new Error("unsupported DCAN version " + bytes[4]);
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const epochSeq = view.getBigUint64(5, false);
    const entryCount = view.getUint32(13, false);
    const merkleRoot = bytes.subarray(17, 49);
    const profile = bytes.subarray(49, 65);
    if (epochSeq === 0n) throw new Error("DCAN epoch_seq must be >= 1");
    if (entryCount === 0 || entryCount > MAX_WINDOW) {
      throw new Error("DCAN entry_count outside 1..=50000");
    }
    if (merkleRoot.every((b) => b === 0)) throw new Error("DCAN merkle_root must be non-zero");
    if (profile.every((b) => b === 0)) throw new Error("DCAN profile_digest must be non-zero");
    return { epochSeq, entryCount, merkleRoot, profileDigest: profile };
  }

  function wrapClassC(dcanBytes) {
    const pushed = new Uint8Array(8 + dcanBytes.length);
    pushed.set([0x6f, 0x6d, 0x6e, 0x69, 0x00, 0x00, 0x00, 0xc8], 0);
    pushed.set(dcanBytes, 8);
    const script = new Uint8Array(2 + pushed.length);
    script[0] = 0x6a;
    script[1] = pushed.length;
    script.set(pushed, 2);
    return script;
  }

  function requireCanonicalHex64(value, label) {
    if (typeof value !== "string" || !/^[0-9a-f]{64}$/.test(value)) {
      throw new Error(label + " must be 64 lowercase hex characters");
    }
    return value;
  }

  function requireUint(value, label) {
    if (typeof value !== "number" || !Number.isInteger(value) || value < 0) {
      throw new Error(label + " must be a non-negative JSON integer");
    }
    return value;
  }

  function utf8ByteLength(value) {
    return te.encode(value).length;
  }

  function requireAttrToken(value, label, max) {
    if (typeof value !== "string") {
      throw new Error(label + " must be 1..=" + max + " bytes");
    }
    const nbytes = utf8ByteLength(value);
    if (nbytes < 1 || nbytes > max) {
      throw new Error(label + " must be 1..=" + max + " bytes");
    }
    for (let i = 0; i < value.length; i++) {
      const c = value.charCodeAt(i);
      if (c < 0x20 || c === 0x7f) {
        throw new Error(label + " must not contain control characters");
      }
    }
    return value;
  }

  function unwrapAnchorHex(anchorHex) {
    let bytes = hexToBytes(anchorHex);
    if (bytes.length === 65) {
      return decodeDcan(bytes);
    }
    if (bytes[0] === 0x6a) {
      if (bytes.length !== 75 || bytes[1] !== 0x49) {
        throw new Error("Class C DCAN OP_RETURN must be the canonical 75-byte direct-push script");
      }
      if (bytes[2] !== 0x6f || bytes[3] !== 0x6d || bytes[4] !== 0x6e || bytes[5] !== 0x69) {
        throw new Error("OP_RETURN push missing omni Class C prefix");
      }
      if (bytes[6] !== 0 || bytes[7] !== 0 || bytes[8] !== 0 || bytes[9] !== 0xc8) {
        throw new Error("expected Omni AnyData header");
      }
      return decodeDcan(bytes.subarray(10));
    }
    throw new Error("anchor_hex must be a 65-byte DCAN v1 payload or a canonical 75-byte Class C OP_RETURN script");
  }

  function randomBytes(n) {
    const out = new Uint8Array(n);
    crypto.getRandomValues(out);
    return out;
  }

  async function deriveAesKey(passphrase, salt) {
    const base = await crypto.subtle.importKey(
      "raw",
      te.encode(passphrase),
      "PBKDF2",
      false,
      ["deriveKey"]
    );
    return crypto.subtle.deriveKey(
      { name: "PBKDF2", salt, iterations: 100000, hash: "SHA-256" },
      base,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  }

  async function encryptRecord(plaintextObj, passphrase) {
    if (!passphrase || passphrase.length < 8) {
      throw new Error("passphrase must be at least 8 characters");
    }
    const salt = randomBytes(16);
    const iv = randomBytes(12);
    const key = await deriveAesKey(passphrase, salt);
    const pt = te.encode(JSON.stringify(plaintextObj));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, pt));
    return {
      alg: "AES-256-GCM",
      kdf: "PBKDF2-SHA-256",
      iterations: 100000,
      salt_hex: bytesToHex(salt),
      iv_hex: bytesToHex(iv),
      ciphertext_hex: bytesToHex(ct),
    };
  }

  function defaultAttributes(kind, overrides) {
    const base = RECORD_TEMPLATES[kind];
    if (!base) throw new Error("unknown record kind");
    return base.map(([name, value]) => {
      const over = overrides && overrides[name] != null ? String(overrides[name]) : value;
      return { name, value: over };
    });
  }

  async function createLocalRecord(opts) {
    const kind = opts.kind || "insurance_policy";
    const attrs = defaultAttributes(kind, opts.overrides || {});
    const salts = attrs.map(() => randomBytes(32));
    const leaves = attrs.map((a, i) => ({
      index: i,
      name: a.name,
      value: a.value,
      salt: salts[i],
      salt_hex: bytesToHex(salts[i]),
      chain_hash: saltedChainHash(i, salts[i], a.name, a.value),
    }));
    const encrypted = await encryptRecord(
      { kind, attributes: attrs, note: "demo-only synthetic fields" },
      opts.passphrase
    );
    return {
      kind,
      attributes: attrs,
      leaves,
      encrypted,
      legalHold: false,
      holdId: "",
      vaultStatus: "active",
    };
  }

  function sealAnchor(record, epochSeq) {
    const hashes = record.leaves.map((l) => l.chain_hash);
    const leafHashes = hashes.map(ductorMerkleLeaf);
    const root = merkleRootFromLeaves(leafHashes);
    const digest = profileDigest(DOMAIN);
    const anchor = {
      epochSeq: epochSeq || 1,
      entryCount: hashes.length,
      merkleRoot: root,
      profileDigest: digest,
    };
    const dcan = encodeDcan(anchor);
    const script = wrapClassC(dcan);
    record.anchor = {
      domain: DOMAIN,
      epoch_seq: String(anchor.epochSeq),
      entry_count: anchor.entryCount,
      merkle_root_hex: bytesToHex(root),
      profile_digest_hex: bytesToHex(digest),
      anchor_hex: bytesToHex(dcan),
      op_return_hex: bytesToHex(script),
      property_vault: {
        status: record.vaultStatus,
        legal_hold: record.legalHold,
        hold_id: record.holdId || "",
        fence: record.legalHold
          ? "legal-hold fence active: deletion and destructive export blocked"
          : "no active legal hold",
      },
    };
    record.paths = hashes.map((_, i) => merklePathFromLeaves(leafHashes, i));
    return record.anchor;
  }

  function exportSelectiveProof(record, attributeName) {
    if (!record.anchor) throw new Error("seal the vault before exporting a proof");
    const leaf = record.leaves.find((l) => l.name === attributeName);
    if (!leaf) throw new Error("unknown attribute for selective disclosure");
    return {
      schema: "mastercoin-sovereign-vault-proof/v1",
      domain: DOMAIN,
      anchor_hex: record.anchor.anchor_hex,
      op_return_hex: record.anchor.op_return_hex,
      count: record.leaves.length,
      path: record.paths[leaf.index].slice(),
      legal_hold: !!record.legalHold,
      hold_id: record.holdId || "",
      vault_status: record.vaultStatus,
      disclosed: {
        index: leaf.index,
        name: leaf.name,
        value: leaf.value,
        salt_hex: leaf.salt_hex,
      },
    };
  }

  function verifyProofBundle(bundle) {
    const fail = (state, error, extra) => Object.assign({
      state,
      valid: false,
      domain: (bundle && bundle.domain) || "",
      root_hex: "",
      error,
    }, extra || {});
    try {
      if (!bundle || typeof bundle !== "object") {
        return fail("TAMPERED", "proof bundle must be a JSON object");
      }
      const domain = requireAttrToken(bundle.domain || DOMAIN, "domain", 128);
      const decoded = unwrapAnchorHex(bundle.anchor_hex || bundle.op_return_hex);
      const rootHex = bytesToHex(decoded.merkleRoot);
      const expected = profileDigest(domain);
      if (bytesToHex(decoded.profileDigest) !== bytesToHex(expected)) {
        return fail("TAMPERED", "wrong domain: DCAN profile_digest mismatch", { domain, root_hex: rootHex });
      }
      const disclosed = bundle.disclosed || {};
      const index = requireUint(disclosed.index, "index");
      const count = requireUint(bundle.count, "count");
      if (count !== decoded.entryCount) {
        return fail("TAMPERED", "proof count does not match DCAN entry_count", { domain, root_hex: rootHex });
      }
      const saltHex = requireCanonicalHex64(disclosed.salt_hex, "salt_hex");
      const salt = hexToBytes(saltHex);
      if (salt.length !== 32 || salt.every((b) => b === 0)) {
        return fail("TAMPERED", "salt_hex must be 32 non-zero bytes", { domain, root_hex: rootHex });
      }
      const name = requireAttrToken(disclosed.name, "attribute_name", 64);
      const value = requireAttrToken(disclosed.value, "attribute_value", 256);
      const chain = saltedChainHash(index, salt, name, value);
      const leaf = ductorMerkleLeaf(chain);
      const computed = merklePathRoot(index, count, leaf, bundle.path || []);
      if (bytesToHex(computed) !== rootHex) {
        return fail("TAMPERED", "RFC 9162 Merkle root mismatch", { domain, root_hex: rootHex });
      }
      if (
        Object.prototype.hasOwnProperty.call(bundle, "legal_hold") &&
        typeof bundle.legal_hold !== "boolean"
      ) {
        return fail("TAMPERED", "legal_hold must be a JSON boolean", { domain, root_hex: rootHex });
      }
      if (bundle.legal_hold === true) {
        return {
          state: "LEGAL-HOLD",
          valid: true,
          domain,
          root_hex: rootHex,
          error: "",
          hold_id: bundle.hold_id || "",
        };
      }
      return { state: "PASS", valid: true, domain, root_hex: rootHex, error: "" };
    } catch (err) {
      return fail("TAMPERED", err && err.message ? err.message : String(err));
    }
  }

  function flattenForWasm(bundle) {
    return {
      anchor_hex: bundle.anchor_hex,
      domain: bundle.domain,
      count: bundle.count,
      path: bundle.path,
      index: bundle.disclosed.index,
      attribute_name: bundle.disclosed.name,
      attribute_value: bundle.disclosed.value,
      salt_hex: bundle.disclosed.salt_hex,
    };
  }

  root.SovereignVault = {
    DOMAIN,
    RECORD_TEMPLATES,
    sha256Hex,
    sha256Bytes,
    bytesToHex,
    hexToBytes,
    saltedChainHash,
    createLocalRecord,
    sealAnchor,
    exportSelectiveProof,
    verifyProofBundle,
    flattenForWasm,
    encodeDcan,
    wrapClassC,
  };
})(typeof globalThis !== "undefined" ? globalThis : window);
