/**
 * Mastercoin Records (`DCAN` v1) L1 Anchor, Legal-Hold & Transfer Bundle Module.
 *
 * Byte-for-byte parity with:
 * - `rust/crates/mastercoin-wire/src/ductor_anchor.rs` (65-byte `DCAN` v1 inside `AnyData` type 200)
 * - `rust/crates/mastercoin-escrow/src/record_contract.rs` (`mastercoin-record-contract/v1`,
 *   `mastercoin-title/v1`, anti-stranger-release legal-hold checks)
 * - `web/home-services-demo/docvault.js` (75-byte Class C `OP_RETURN` carrier)
 *
 * Zero external dependencies, zero `node:*` imports, exact `BigInt` integer math.
 */

import {
  MAX_U64,
  bytesToHex,
  concatBytes,
  constantTimeEqual,
  hasControlChars,
  hexToBytes,
  isCanonicalLowerHex,
  isValidCompressedPubkeyHex,
  parseExactBigInt,
  sha256Bytes,
  sha256Hex,
  toBytes,
} from "./crypto.mjs";
import { serializeCanonicalJson } from "./catalog.mjs";

export const DCAN_MAGIC = Object.freeze([0x44, 0x43, 0x41, 0x4e]); // "DCAN"
export const DCAN_VERSION = 1;
export const DCAN_ANCHOR_BYTES = 65;
export const DCAN_CLASS_C_OP_RETURN_BYTES = 75;
export const MAX_DUCTOR_WITNESS_WINDOW = 50_000;
export const DUCTOR_MERKLE_LEAF_PREFIX = "\x00sj-chain-hash-v1\n";

export const RECORD_CONTRACT_DCAN_PROFILE = "mastercoin-record-contract/v1";
export const TITLE_DCAN_PROFILE = "mastercoin-title/v1";
export const DOC_VAULT_DCAN_PROFILE = "mastercoin-doc-vault/v1";
export const PROPERTY_DOSSIER_DCAN_PROFILE = "mastercoin-property-dossier/v1";
export const MLS_DCAN_PROFILE = "mastercoin-open-mls/v1";
export const SELECTIVE_RECEIPT_DCAN_PROFILE = "ledger-selective-receipt-v1";

const OMNI_MAGIC_BYTES = new Uint8Array([0x6f, 0x6d, 0x6e, 0x69]); // "omni"
const ANYDATA_TYPE_BYTES = new Uint8Array([0x00, 0x00, 0x00, 0xc8]); // v0, type 200
const MAX_WARRANTY_DAYS = 36_500;

function toExactBytes(input, expectedLen, label) {
  let bytes;
  if (input instanceof Uint8Array) {
    bytes = input;
  } else if (typeof input === "string") {
    const clean = input.trim().toLowerCase();
    if (!isCanonicalLowerHex(clean, expectedLen)) {
      throw new Error(`${label} must be ${expectedLen * 2} lowercase hex chars`);
    }
    bytes = hexToBytes(clean, expectedLen);
  } else {
    throw new Error(`${label} must be a Uint8Array or ${expectedLen * 2}-char lowercase hex string`);
  }
  if (expectedLen !== undefined && bytes.length !== expectedLen) {
    throw new Error(`${label} must be exactly ${expectedLen} bytes, got ${bytes.length}`);
  }
  return bytes;
}

function largestPowerOfTwoLessThan(n) {
  let k = 1;
  while ((k << 1) < n) k <<= 1;
  return k;
}

function ctBytesEqual(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array)) return false;
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export function ductorProfileDigest(profile) {
  if (typeof profile !== "string" || profile.length === 0 || profile.length > 256 || hasControlChars(profile)) {
    throw new Error("DCAN profile must be a non-empty printable string (<= 256 chars)");
  }
  return sha256Bytes(toBytes(profile)).slice(0, 16);
}

export function ductorLeafHash(chainHashHex) {
  if (!isCanonicalLowerHex(chainHashHex, 32)) {
    throw new Error("chain_hash must be 64 lowercase hex characters");
  }
  return sha256Bytes(concatBytes(toBytes(DUCTOR_MERKLE_LEAF_PREFIX), toBytes(chainHashHex)));
}

export function ductorNodeHash(leftBytes, rightBytes) {
  const left = toExactBytes(leftBytes, 32, "left node hash");
  const right = toExactBytes(rightBytes, 32, "right node hash");
  return sha256Bytes(concatBytes(new Uint8Array([0x01]), left, right));
}

function merkleSubroot(leaves, start, len) {
  if (len === 1) return leaves[start];
  const k = largestPowerOfTwoLessThan(len);
  return ductorNodeHash(merkleSubroot(leaves, start, k), merkleSubroot(leaves, start + k, len - k));
}

function buildSubpath(leaves, start, len, relIndex, out) {
  if (len === 1) return;
  const k = largestPowerOfTwoLessThan(len);
  if (relIndex < k) {
    buildSubpath(leaves, start, k, relIndex, out);
    out.push(bytesToHex(merkleSubroot(leaves, start + k, len - k)));
  } else {
    buildSubpath(leaves, start + k, len - k, relIndex - k, out);
    out.push(bytesToHex(merkleSubroot(leaves, start, k)));
  }
}

export function buildDuctorMerkleTree(chainHashHexList) {
  if (!Array.isArray(chainHashHexList) || chainHashHexList.length === 0) {
    throw new Error("chainHashHexList must be a non-empty array");
  }
  if (chainHashHexList.length > MAX_DUCTOR_WITNESS_WINDOW) {
    throw new Error(`chainHashHexList exceeds MAX_DUCTOR_WITNESS_WINDOW (${MAX_DUCTOR_WITNESS_WINDOW})`);
  }
  const leaves = chainHashHexList.map((h) => ductorLeafHash(h));
  const rootBytes = merkleSubroot(leaves, 0, leaves.length);
  return {
    root: bytesToHex(rootBytes),
    rootBytes,
    count: leaves.length,
    inclusionPath(index) {
      if (!Number.isInteger(index) || index < 0 || index >= leaves.length) {
        throw new RangeError(`leaf index ${index} out of bounds for count ${leaves.length}`);
      }
      const path = [];
      buildSubpath(leaves, 0, leaves.length, index, path);
      return path;
    },
  };
}

function verifySubpath(relIndex, len, leafBytes, pathHexList, cursor) {
  if (len === 1) {
    return leafBytes;
  }
  const k = largestPowerOfTwoLessThan(len);
  if (relIndex < k) {
    const left = verifySubpath(relIndex, k, leafBytes, pathHexList, cursor);
    if (cursor.pos >= pathHexList.length) throw new Error("Truncated DCAN Merkle inclusion path");
    const right = toExactBytes(pathHexList[cursor.pos++], 32, "sibling hash");
    return ductorNodeHash(left, right);
  }
  const right = verifySubpath(relIndex - k, len - k, leafBytes, pathHexList, cursor);
  if (cursor.pos >= pathHexList.length) throw new Error("Truncated DCAN Merkle inclusion path");
  const left = toExactBytes(pathHexList[cursor.pos++], 32, "sibling hash");
  return ductorNodeHash(left, right);
}

export function verifyDuctorInclusionPath(index, count, chainHashHex, pathHexList, expectedRootHex) {
  try {
    if (!Number.isInteger(count) || count < 1 || count > MAX_DUCTOR_WITNESS_WINDOW) return false;
    if (!Number.isInteger(index) || index < 0 || index >= count) return false;
    if (!Array.isArray(pathHexList)) return false;
    if (!isCanonicalLowerHex(expectedRootHex, 32)) return false;
    const leafBytes = ductorLeafHash(chainHashHex);
    const cursor = { pos: 0 };
    const computed = verifySubpath(index, count, leafBytes, pathHexList, cursor);
    if (cursor.pos !== pathHexList.length) return false;
    return ctBytesEqual(computed, hexToBytes(expectedRootHex, 32));
  } catch {
    return false;
  }
}

export function encodeDcanAnchor({
  epochSeq,
  entryCount,
  merkleRoot,
  profile = RECORD_CONTRACT_DCAN_PROFILE,
} = {}) {
  const epochBig = parseExactBigInt(epochSeq, { min: 1n, max: MAX_U64, name: "epochSeq" });
  if (!Number.isInteger(entryCount) || entryCount < 1 || entryCount > MAX_DUCTOR_WITNESS_WINDOW) {
    throw new Error(`DCAN entryCount must be in 1..=${MAX_DUCTOR_WITNESS_WINDOW}`);
  }
  const rootBytes = toExactBytes(merkleRoot, 32, "DCAN merkleRoot");
  if (rootBytes.every((b) => b === 0)) {
    throw new Error("DCAN merkleRoot must not be all zeros");
  }
  const digest16 = ductorProfileDigest(profile);

  const out = new Uint8Array(DCAN_ANCHOR_BYTES);
  out[0] = DCAN_MAGIC[0];
  out[1] = DCAN_MAGIC[1];
  out[2] = DCAN_MAGIC[2];
  out[3] = DCAN_MAGIC[3];
  out[4] = DCAN_VERSION;
  const view = new DataView(out.buffer);
  view.setBigUint64(5, epochBig, false);
  view.setUint32(13, entryCount, false);
  out.set(rootBytes, 17);
  out.set(digest16, 49);
  return out;
}

export function decodeDcanAnchor(bytesOrHex, expectedProfile = null) {
  const bytes = toExactBytes(bytesOrHex, DCAN_ANCHOR_BYTES, "DCAN anchor");
  if (
    bytes[0] !== DCAN_MAGIC[0] ||
    bytes[1] !== DCAN_MAGIC[1] ||
    bytes[2] !== DCAN_MAGIC[2] ||
    bytes[3] !== DCAN_MAGIC[3]
  ) {
    throw new Error('invalid DCAN magic (expected ASCII "DCAN")');
  }
  if (bytes[4] !== DCAN_VERSION) {
    throw new Error(`unsupported DCAN version ${bytes[4]} (expected ${DCAN_VERSION})`);
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const epochSeq = view.getBigUint64(5, false);
  const entryCount = view.getUint32(13, false);
  const merkleRoot = bytes.slice(17, 49);
  const profileDigest = bytes.slice(49, 65);

  if (epochSeq < 1n) {
    throw new Error("DCAN epochSeq must be >= 1");
  }
  if (entryCount < 1 || entryCount > MAX_DUCTOR_WITNESS_WINDOW) {
    throw new Error(`DCAN entryCount must be in 1..=${MAX_DUCTOR_WITNESS_WINDOW}, got ${entryCount}`);
  }
  if (merkleRoot.every((b) => b === 0)) {
    throw new Error("DCAN merkleRoot must not be all zeros");
  }
  if (expectedProfile !== null) {
    const want = ductorProfileDigest(expectedProfile);
    if (!ctBytesEqual(profileDigest, want)) {
      throw new Error(`DCAN profileDigest does not match expected profile '${expectedProfile}'`);
    }
  }

  return {
    magic: "DCAN",
    version: DCAN_VERSION,
    epochSeq,
    entryCount,
    merkleRootHex: bytesToHex(merkleRoot),
    profileDigestHex: bytesToHex(profileDigest),
    profile: expectedProfile,
    sizeBytes: DCAN_ANCHOR_BYTES,
  };
}

export function wrapDcanClassCOpReturn(dcanBytesOrHex) {
  const dcan = toExactBytes(dcanBytesOrHex, DCAN_ANCHOR_BYTES, "DCAN anchor");
  decodeDcanAnchor(dcan);
  const payload = concatBytes(OMNI_MAGIC_BYTES, ANYDATA_TYPE_BYTES, dcan);
  const script = new Uint8Array(2 + payload.length);
  script[0] = 0x6a; // OP_RETURN
  script[1] = payload.length; // 0x49 (73 bytes)
  script.set(payload, 2);
  return script;
}

export function unwrapDcanClassCOpReturn(scriptBytesOrHex, expectedProfile = null) {
  const script = toExactBytes(scriptBytesOrHex, DCAN_CLASS_C_OP_RETURN_BYTES, "DCAN OP_RETURN script");
  if (script[0] !== 0x6a || script[1] !== 73) {
    throw new Error("invalid Class C OP_RETURN framing for DCAN (expected 6a 49 ...)");
  }
  if (!ctBytesEqual(script.subarray(2, 6), OMNI_MAGIC_BYTES)) {
    throw new Error('invalid Omni Class C magic (expected "omni")');
  }
  if (!ctBytesEqual(script.subarray(6, 10), ANYDATA_TYPE_BYTES)) {
    throw new Error("invalid Omni message header (expected v0 AnyData type 200)");
  }
  return decodeDcanAnchor(script.subarray(10, 75), expectedProfile);
}

/**
 * Verify a Mastercoin Record (`DCAN` v1) bundle for checkout readiness.
 * Enforces owner match, Active vault status, Merkle inclusion, and strict
 * anti-stranger-release legal-hold checks.
 */
export function verifyRecordForCheckout(recordBundle, options = {}) {
  const rejectedReleases = [];
  const activeHolds = [];
  try {
    if (!recordBundle || typeof recordBundle !== "object" || Array.isArray(recordBundle)) {
      return {
        ok: false,
        checkoutAllowed: false,
        code: "deny/malformed_record",
        error: "Record bundle must be a plain object",
        activeHolds,
        rejectedReleases,
      };
    }

    const vaultId = recordBundle.vault_id;
    if (typeof vaultId !== "string" || vaultId.length === 0 || vaultId.length > 128 || hasControlChars(vaultId)) {
      return {
        ok: false,
        checkoutAllowed: false,
        code: "deny/invalid_vault_id",
        error: "vault_id must be a non-empty printable string (<= 128 chars)",
        activeHolds,
        rejectedReleases,
      };
    }

    if (recordBundle.vault_status !== "Active") {
      return {
        ok: false,
        checkoutAllowed: false,
        code: "deny/vault_not_active",
        error: `Vault status '${String(recordBundle.vault_status)}' is not Active`,
        activeHolds,
        rejectedReleases,
      };
    }

    if (options.expectedSellerPubkey !== undefined && options.expectedSellerPubkey !== null) {
      if (
        typeof recordBundle.owner_pubkey !== "string" ||
        !isValidCompressedPubkeyHex(recordBundle.owner_pubkey) ||
        !constantTimeEqual(recordBundle.owner_pubkey, options.expectedSellerPubkey)
      ) {
        return {
          ok: false,
          checkoutAllowed: false,
          code: "deny/owner_mismatch",
          error: "Record owner_pubkey does not match expected seller pubkey",
          activeHolds,
          rejectedReleases,
        };
      }
    }

    const rawAnchor = recordBundle.dcan_anchor ?? recordBundle.op_return_hex ?? recordBundle.dcan_hex;
    let anchor;
    const expectedProfile = options.expectedProfile ?? null;
    if (rawAnchor instanceof Uint8Array) {
      anchor =
        rawAnchor.length === DCAN_CLASS_C_OP_RETURN_BYTES
          ? unwrapDcanClassCOpReturn(rawAnchor, expectedProfile)
          : decodeDcanAnchor(rawAnchor, expectedProfile);
    } else if (typeof rawAnchor === "string") {
      const clean = rawAnchor.trim().toLowerCase();
      anchor =
        clean.length === DCAN_CLASS_C_OP_RETURN_BYTES * 2
          ? unwrapDcanClassCOpReturn(clean, expectedProfile)
          : decodeDcanAnchor(clean, expectedProfile);
    } else {
      throw new Error("Missing dcan_anchor / dcan_hex / op_return_hex");
    }

    const chainHash = recordBundle.chain_hash;
    if (!isCanonicalLowerHex(chainHash, 32)) {
      return {
        ok: false,
        checkoutAllowed: false,
        code: "deny/invalid_chain_hash",
        error: "chain_hash must be 64 lowercase hex characters",
        activeHolds,
        rejectedReleases,
      };
    }

    if (recordBundle.merkle_proof !== undefined && recordBundle.merkle_proof !== null) {
      const mp = recordBundle.merkle_proof;
      if (
        typeof mp !== "object" ||
        mp.count !== anchor.entryCount ||
        !verifyDuctorInclusionPath(mp.index, mp.count, chainHash, mp.path, anchor.merkleRootHex)
      ) {
        return {
          ok: false,
          checkoutAllowed: false,
          code: "deny/merkle_mismatch",
          error: "Record Merkle inclusion proof failed verification against DCAN anchor",
          activeHolds,
          rejectedReleases,
        };
      }
    } else {
      if (anchor.entryCount !== 1) {
        return {
          ok: false,
          checkoutAllowed: false,
          code: "deny/missing_merkle_proof",
          error: `Multi-entry DCAN anchor (entryCount=${anchor.entryCount}) requires merkle_proof`,
          activeHolds,
          rejectedReleases,
        };
      }
      const computedRoot = bytesToHex(ductorLeafHash(chainHash));
      if (!constantTimeEqual(computedRoot, anchor.merkleRootHex)) {
        return {
          ok: false,
          checkoutAllowed: false,
          code: "deny/merkle_mismatch",
          error: "Single-entry DCAN merkleRoot does not match chain_hash",
          activeHolds,
          rejectedReleases,
        };
      }
    }

    // Legal-hold evaluation with strict anti-stranger-release and vault binding checks.
    const holds = Array.isArray(recordBundle.legal_holds) ? recordBundle.legal_holds : [];
    const releases = Array.isArray(recordBundle.hold_releases) ? recordBundle.hold_releases : [];

    for (const hold of holds) {
      if (!hold || typeof hold !== "object") {
        return {
          ok: false,
          checkoutAllowed: false,
          code: "deny/malformed_hold",
          error: "Malformed legal hold entry",
          activeHolds,
          rejectedReleases,
        };
      }
      if (hold.vault_id !== vaultId) {
        return {
          ok: false,
          checkoutAllowed: false,
          code: "deny/cross_vault_hold",
          error: `Legal hold '${String(hold.hold_id)}' targets mismatched vault_id`,
          activeHolds,
          rejectedReleases,
        };
      }
      if (
        typeof hold.hold_id !== "string" ||
        hold.hold_id.length === 0 ||
        typeof hold.placed_by !== "string" ||
        hold.placed_by.length === 0 ||
        hasControlChars(hold.placed_by)
      ) {
        return {
          ok: false,
          checkoutAllowed: false,
          code: "deny/malformed_hold",
          error: "Legal hold missing valid hold_id or placed_by authority",
          activeHolds,
          rejectedReleases,
        };
      }
      const placedUnix = parseExactBigInt(hold.placed_unix, { min: 1n, max: MAX_U64, name: "placed_unix" });

      let cleared = false;
      for (const rel of releases) {
        if (!rel || typeof rel !== "object" || rel.hold_id !== hold.hold_id) continue;
        if (rel.vault_id !== hold.vault_id) {
          rejectedReleases.push({
            hold_id: hold.hold_id,
            reason: "cross_vault_release",
          });
          continue;
        }
        if (
          typeof rel.released_by !== "string" ||
          !constantTimeEqual(rel.released_by, hold.placed_by)
        ) {
          rejectedReleases.push({
            hold_id: hold.hold_id,
            reason: "stranger_release_denied",
          });
          continue;
        }
        let releasedUnix;
        try {
          releasedUnix = parseExactBigInt(rel.released_unix, { min: 1n, max: MAX_U64, name: "released_unix" });
        } catch {
          rejectedReleases.push({
            hold_id: hold.hold_id,
            reason: "invalid_release_timestamp",
          });
          continue;
        }
        if (releasedUnix < placedUnix) {
          rejectedReleases.push({
            hold_id: hold.hold_id,
            reason: "release_before_hold",
          });
          continue;
        }
        cleared = true;
        break;
      }

      if (!cleared) {
        activeHolds.push({
          hold_id: hold.hold_id,
          vault_id: hold.vault_id,
          placed_by: hold.placed_by,
          reason: typeof hold.reason === "string" ? hold.reason : "unspecified",
        });
      }
    }

    if (activeHolds.length > 0) {
      return {
        ok: false,
        checkoutAllowed: false,
        code: "deny/legal_hold_active",
        error: `deny/legal_hold_active: checkout blocked by ${activeHolds.length} active hold(s)`,
        activeHolds,
        rejectedReleases,
      };
    }

    return {
      ok: true,
      checkoutAllowed: true,
      anchor,
      activeHolds: [],
      rejectedReleases,
    };
  } catch (err) {
    return {
      ok: false,
      checkoutAllowed: false,
      code: "deny/dcan_anchor",
      error: err instanceof Error ? err.message : String(err),
      activeHolds,
      rejectedReleases,
    };
  }
}

/**
 * Build a zero-PII Mastercoin Record ownership/warranty transfer bundle anchored to a
 * canonical 65-byte `DCAN` v1 payload and 75-byte Class C `OP_RETURN` script.
 */
export function buildRecordTransferBundle({
  recordId,
  vaultId,
  priorChainHash = null,
  sellerPubkey,
  buyerPubkey,
  settlementTxid = null,
  asset,
  amountAtomic,
  warrantyDays = 0,
  itemSerialHash = null,
  profile = RECORD_CONTRACT_DCAN_PROFILE,
  epochSeq = 1n,
  issuedAtUnix,
} = {}) {
  if (typeof recordId !== "string" || recordId.length === 0 || recordId.length > 128 || hasControlChars(recordId)) {
    throw new Error("recordId must be a non-empty printable string (<= 128 chars)");
  }
  if (typeof vaultId !== "string" || vaultId.length === 0 || vaultId.length > 128 || hasControlChars(vaultId)) {
    throw new Error("vaultId must be a non-empty printable string (<= 128 chars)");
  }
  if (!isValidCompressedPubkeyHex(sellerPubkey)) {
    throw new Error("sellerPubkey must be a valid 33-byte compressed secp256k1 pubkey hex");
  }
  if (!isValidCompressedPubkeyHex(buyerPubkey)) {
    throw new Error("buyerPubkey must be a valid 33-byte compressed secp256k1 pubkey hex");
  }
  if (constantTimeEqual(sellerPubkey, buyerPubkey)) {
    throw new Error("buyerPubkey must differ from sellerPubkey");
  }
  if (priorChainHash !== null && !isCanonicalLowerHex(priorChainHash, 32)) {
    throw new Error("priorChainHash must be 64 lowercase hex characters or null");
  }
  if (settlementTxid !== null && !isCanonicalLowerHex(settlementTxid, 32)) {
    throw new Error("settlementTxid must be 64 lowercase hex characters or null");
  }
  if (itemSerialHash !== null && !isCanonicalLowerHex(itemSerialHash, 32)) {
    throw new Error("itemSerialHash must be 64 lowercase hex characters or null");
  }
  if (typeof asset !== "string" || asset.trim().length === 0 || asset.trim().length > 32 || hasControlChars(asset)) {
    throw new Error("asset must be a non-empty string (<= 32 chars)");
  }
  const amountBig = parseExactBigInt(amountAtomic, { min: 1n, max: MAX_U64, name: "amountAtomic" });
  const epochBig = parseExactBigInt(epochSeq, { min: 1n, max: MAX_U64, name: "epochSeq" });
  const issuedBig = parseExactBigInt(issuedAtUnix, { min: 1n, max: MAX_U64, name: "issuedAtUnix" });
  if (!Number.isInteger(warrantyDays) || warrantyDays < 0 || warrantyDays > MAX_WARRANTY_DAYS) {
    throw new RangeError(`warrantyDays must be an integer in 0..=${MAX_WARRANTY_DAYS}`);
  }

  const event = {
    schema: "mastercoin-record-transfer-event-v1",
    record_id: recordId,
    vault_id: vaultId,
    prior_chain_hash: priorChainHash,
    seller_pubkey: sellerPubkey,
    buyer_pubkey: buyerPubkey,
    settlement_txid: settlementTxid,
    asset: asset.trim(),
    amount_atomic: amountBig.toString(),
    warranty_days: warrantyDays,
    item_serial_hash: itemSerialHash,
    profile,
    issued_at_unix: issuedBig.toString(),
  };
  const chainHash = sha256Hex(serializeCanonicalJson(event));
  const merkleRoot = bytesToHex(ductorLeafHash(chainHash));
  const profileDigestHex = bytesToHex(ductorProfileDigest(profile));
  const dcanBytes = encodeDcanAnchor({
    epochSeq: epochBig,
    entryCount: 1,
    merkleRoot,
    profile,
  });
  const opReturnBytes = wrapDcanClassCOpReturn(dcanBytes);

  return {
    schema: "mastercoin-record-transfer-v1",
    vault_id: vaultId,
    record_id: recordId,
    profile,
    epoch_seq: epochBig.toString(),
    event,
    chain_hash: chainHash,
    merkle_root: merkleRoot,
    profile_digest: profileDigestHex,
    dcan_hex: bytesToHex(dcanBytes),
    op_return_hex: bytesToHex(opReturnBytes),
  };
}
