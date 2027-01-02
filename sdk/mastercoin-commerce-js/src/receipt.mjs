/**
 * Selective-disclosure commerce receipt verifier, RFC 9162 §2.1 Merkle tree
 * verification (byte-for-byte compatible with `rust/crates/mastercoin-escrow/src/receipt_merkle.rs`),
 * and CSV export with spreadsheet formula-injection neutralization.
 *
 * RFC 9162 §2.1 invariants:
 * - Non-padded ordered split at `k = largest power of two strictly less than count`
 * - `leafHash = SHA256(0x00 || "msc-chain-hash-v1\n" || canonical_64_lower_hex)`
 * - `nodeHash = SHA256(0x01 || left[32] || right[32])`
 * - Strictly enforces `1 <= count <= 50_000` (`MAX_WITNESS_PREFIX_ENTRIES`)
 */

import {
  MAX_ATOMIC,
  MAX_U64,
  MIN_ATOMIC,
  VALID_NETWORKS,
  concatBytes,
  constantTimeEqual,
  hasControlChars,
  hexToBytes,
  isCanonicalLowerHex,
  isValidCompressedPubkeyHex,
  parseExactBigInt,
  sha256Hex,
} from "./crypto.mjs";

export const MAX_WITNESS_PREFIX_ENTRIES = 50_000;
export const LEAF_CHAIN_HASH_LABEL = "msc-chain-hash-v1\n";
export const GENESIS_CHAIN_HASH = "0".repeat(64);

const ASSET_TOKEN_RE = /^[A-Za-z0-9._:-]{1,32}$/;
const FORMULA_PREFIXES = new Set(["=", "+", "-", "@", "|", "%"]);
// Unicode format, control, private-use, unassigned characters (category C*)
const UNICODE_FORMAT_RE = /[\p{Cf}\p{Co}\p{Cn}]/gu;

/**
 * RFC 9162 §2.1 left-subtree split size: largest power of two strictly less than `count`.
 * Returns `0` when `count <= 1`.
 * @param {number} count
 * @returns {number}
 */
export function receiptMerkleSplit(count) {
  if (!Number.isInteger(count) || count <= 1) return 0;
  let k = 1;
  while (k << 1 < count) {
    k <<= 1;
  }
  return k;
}

/**
 * Compute RFC 9162 §2.1 domain-separated leaf hash matching `receipt_merkle.rs::leaf_hash`:
 * `SHA256(0x00 || b"msc-chain-hash-v1\n" || canonical_64_lower_hex)`.
 *
 * Strictly rejects non-canonical hex (uppercase, wrong length, whitespace, non-hex).
 * @param {string} chainHashHex
 * @returns {string} 64-char lowercase hex digest
 */
export function leafHash(chainHashHex) {
  if (!isCanonicalLowerHex(chainHashHex, 32)) {
    throw new Error("Malformed 32-byte Merkle leaf hash (expected 64 lowercase hex chars)");
  }
  return sha256Hex(
    concatBytes(new Uint8Array([0x00]), LEAF_CHAIN_HASH_LABEL, chainHashHex),
  );
}

/**
 * Compute RFC 9162 §2.1 domain-separated internal node hash matching `receipt_merkle.rs::node_hash`:
 * `SHA256(0x01 || left[32] || right[32])`.
 * @param {string} leftHex
 * @param {string} rightHex
 * @returns {string} 64-char lowercase hex digest
 */
export function nodeHash(leftHex, rightHex) {
  if (!isCanonicalLowerHex(leftHex, 32) || !isCanonicalLowerHex(rightHex, 32)) {
    throw new Error("Malformed 32-byte Merkle child hash (expected 64 lowercase hex chars)");
  }
  const leftBytes = hexToBytes(leftHex, 32);
  const rightBytes = hexToBytes(rightHex, 32);
  return sha256Hex(concatBytes(new Uint8Array([0x01]), leftBytes, rightBytes));
}

function mthSlice(leaves, start, end) {
  const n = end - start;
  if (n === 1) return leaves[start];
  const k = receiptMerkleSplit(n);
  const left = mthSlice(leaves, start, start + k);
  const right = mthSlice(leaves, start + k, end);
  return nodeHash(left, right);
}

function buildPathSlice(index, leaves, start, end, out) {
  const n = end - start;
  if (n <= 1) return;
  const k = receiptMerkleSplit(n);
  if (index < k) {
    buildPathSlice(index, leaves, start, start + k, out);
    out.push(mthSlice(leaves, start + k, end));
  } else {
    buildPathSlice(index - k, leaves, start + k, end, out);
    out.push(mthSlice(leaves, start, start + k));
  }
}

/**
 * Build an ordered, non-padded RFC 9162 §2.1 Merkle tree from 64-char lowercase hex
 * chain hashes (matching `ReceiptMerkleTree::from_chain_hashes`).
 *
 * @param {string[]} chainHashes
 * @returns {{ count: number, leaves: string[], root: string, inclusionPath: (index: number) => string[] }}
 */
export function buildReceiptMerkleTree(chainHashes) {
  if (!Array.isArray(chainHashes)) {
    throw new TypeError("chainHashes must be an array");
  }
  const count = chainHashes.length;
  if (count === 0 || count > MAX_WITNESS_PREFIX_ENTRIES) {
    throw new RangeError(
      `Invalid Merkle tree entry count ${count} (must be in 1..=${MAX_WITNESS_PREFIX_ENTRIES})`,
    );
  }
  const leaves = chainHashes.map((h) => leafHash(h));
  const root = mthSlice(leaves, 0, count);

  return {
    count,
    leaves: Object.freeze(leaves),
    root,
    inclusionPath(index) {
      if (!Number.isInteger(index) || index < 0 || index >= count) {
        throw new RangeError(`Merkle leaf index ${index} out of window for entry_count ${count}`);
      }
      const out = [];
      buildPathSlice(index, leaves, 0, count, out);
      return out;
    },
  };
}

/**
 * Offline RFC 9162 §2.1.3 Merkle root reconstruction and inclusion proof verification
 * matching `receipt_merkle.rs::verify_inclusion_path`.
 *
 * @param {{
 *   index: number,
 *   count: number,
 *   leafHash: string,
 *   path: string[],
 *   expectedRoot?: string,
 * }} params
 * @returns {{ valid: true, root: string } | { valid: false, error: string, root?: string }}
 */
export function verifyInclusionPath(params) {
  if (!params || typeof params !== "object") {
    return { valid: false, error: "Merkle proof params must be an object" };
  }
  const { index, count, leafHash: leafHashHex, path, expectedRoot } = params;

  if (!Number.isInteger(count) || count < 1 || count > MAX_WITNESS_PREFIX_ENTRIES) {
    return {
      valid: false,
      error: `Invalid Merkle tree entry count ${count} (must be in 1..=${MAX_WITNESS_PREFIX_ENTRIES})`,
    };
  }
  if (!Number.isInteger(index) || index < 0 || index >= count) {
    return {
      valid: false,
      error: `Merkle leaf index ${index} out of window for entry_count ${count}`,
    };
  }
  if (!isCanonicalLowerHex(leafHashHex, 32)) {
    return { valid: false, error: "Malformed 32-byte Merkle leaf hash" };
  }
  if (!Array.isArray(path)) {
    return { valid: false, error: "Merkle inclusion path must be an array" };
  }

  // Record exact top-down split directions for (index, count).
  const isRightChild = [];
  let curIdx = index;
  let curCnt = count;
  while (curCnt > 1) {
    const k = receiptMerkleSplit(curCnt);
    if (curIdx < k) {
      isRightChild.push(false);
      curCnt = k;
    } else {
      isRightChild.push(true);
      curIdx -= k;
      curCnt -= k;
    }
  }

  const depth = isRightChild.length;
  if (path.length !== depth) {
    return {
      valid: false,
      error: `Invalid RFC 9162 inclusion path length: expected ${depth}, got ${path.length}`,
    };
  }

  let acc = leafHashHex;
  for (let step = 0; step < depth; step++) {
    const sib = path[step];
    if (!isCanonicalLowerHex(sib, 32)) {
      return { valid: false, error: `Malformed 32-byte Merkle sibling hash at step ${step}` };
    }
    const rightChild = isRightChild[depth - 1 - step];
    acc = rightChild ? nodeHash(sib, acc) : nodeHash(acc, sib);
  }

  if (expectedRoot !== undefined) {
    if (!isCanonicalLowerHex(expectedRoot, 32)) {
      return { valid: false, error: "Malformed 32-byte expected Merkle root" };
    }
    if (!constantTimeEqual(acc, expectedRoot)) {
      return {
        valid: false,
        root: acc,
        error: "RFC 9162 Merkle root mismatch against expected checkpoint root",
      };
    }
  }

  return { valid: true, root: acc };
}

/**
 * Verify a selective-disclosure Mastercoin commerce receipt offline.
 *
 * Validates:
 * - Required fields (`receipt_id`, `network`, `seller_pubkey`, `asset`, `timestamp_unix`,
 *   `line_items`, `subtotal_atomic`, `total_atomic`, `merkle_proof`)
 * - Exact BigInt line-item multiplication and receipt total reconciliation
 * - Optional `payout_splits` sum parity against `total_atomic`
 * - RFC 9162 §2.1 domain-separated Merkle inclusion proof against `checkpoint_root`
 * - Optional `expectedNetwork` and `trustedRoots` pinning
 *
 * @param {object} receipt
 * @param {{ expectedNetwork?: "mainnet" | "signet" | "regtest", trustedRoots?: string[] | Set<string> }} [options]
 * @returns {{ valid: true, receiptId: string, totalAtomic: bigint, computedRoot: string } | { valid: false, errors: string[] }}
 */
export function verifyReceipt(receipt, options = {}) {
  const errors = [];
  if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) {
    return { valid: false, errors: ["Receipt must be a non-null plain object"] };
  }

  const receiptId = receipt.receipt_id;
  if (
    typeof receiptId !== "string" ||
    receiptId.length === 0 ||
    receiptId.length > 128 ||
    hasControlChars(receiptId)
  ) {
    errors.push("receipt_id must be a non-empty string (1..=128 chars) without control characters");
  }

  const network = receipt.network;
  if (typeof network !== "string" || !VALID_NETWORKS.includes(network)) {
    errors.push(`Unsupported network: ${network}`);
  } else if (options.expectedNetwork !== undefined && network !== options.expectedNetwork) {
    errors.push(
      `Cross-network receipt mismatch: got "${network}", expected "${options.expectedNetwork}"`,
    );
  }

  if (!isValidCompressedPubkeyHex(receipt.seller_pubkey)) {
    errors.push("seller_pubkey must be a valid 33-byte compressed secp256k1 pubkey (66 lowercase hex)");
  }

  if (typeof receipt.asset !== "string" || !ASSET_TOKEN_RE.test(receipt.asset)) {
    errors.push(`Invalid asset token: ${receipt.asset}`);
  }

  try {
    parseExactBigInt(receipt.timestamp_unix, {
      min: 1n,
      max: MAX_U64,
      name: "timestamp_unix",
    });
  } catch (err) {
    errors.push(err.message);
  }

  // Validate line items & exact BigInt subtotal
  let computedSubtotal = 0n;
  if (!Array.isArray(receipt.line_items) || receipt.line_items.length === 0) {
    errors.push("line_items must be a non-empty array");
  } else if (receipt.line_items.length > 10_000) {
    errors.push("line_items exceeds maximum of 10,000 items");
  } else {
    for (let i = 0; i < receipt.line_items.length; i++) {
      const item = receipt.line_items[i];
      if (!item || typeof item !== "object" || Array.isArray(item)) {
        errors.push(`line_items[${i}] must be an object`);
        continue;
      }
      const label = item.sku ?? item.description;
      if (typeof label !== "string" || label.length === 0 || label.length > 300 || hasControlChars(label)) {
        errors.push(`line_items[${i}] must have a non-empty sku or description without control chars`);
      }
      let qty;
      let unitPrice;
      let lineTotal;
      try {
        qty = parseExactBigInt(item.quantity, {
          min: 1n,
          max: MAX_ATOMIC,
          name: `line_items[${i}].quantity`,
        });
        unitPrice = parseExactBigInt(item.unit_price_atomic, {
          min: MIN_ATOMIC,
          max: MAX_ATOMIC,
          name: `line_items[${i}].unit_price_atomic`,
        });
        lineTotal = parseExactBigInt(item.line_total_atomic, {
          min: MIN_ATOMIC,
          max: MAX_ATOMIC,
          name: `line_items[${i}].line_total_atomic`,
        });
        const expectedLineTotal = qty * unitPrice;
        if (expectedLineTotal > MAX_ATOMIC) {
          errors.push(`line_items[${i}] line total overflows MAX_ATOMIC`);
        } else if (lineTotal !== expectedLineTotal) {
          errors.push(
            `line_items[${i}].line_total_atomic (${lineTotal}) != quantity * unit_price_atomic (${expectedLineTotal})`,
          );
        } else {
          computedSubtotal += lineTotal;
          if (computedSubtotal > MAX_ATOMIC) {
            errors.push("Cumulative subtotal overflows MAX_ATOMIC");
          }
        }
      } catch (err) {
        errors.push(err.message);
      }
    }
  }

  let subtotal = 0n;
  let tax = 0n;
  let shipping = 0n;
  let fee = 0n;
  let discount = 0n;
  let total = 0n;

  try {
    subtotal = parseExactBigInt(receipt.subtotal_atomic, {
      min: MIN_ATOMIC,
      max: MAX_ATOMIC,
      name: "subtotal_atomic",
    });
    if (Array.isArray(receipt.line_items) && receipt.line_items.length > 0 && subtotal !== computedSubtotal) {
      errors.push(`subtotal_atomic (${subtotal}) != sum of line_items (${computedSubtotal})`);
    }
  } catch (err) {
    errors.push(err.message);
  }

  try {
    tax = parseExactBigInt(receipt.tax_atomic ?? 0n, {
      min: 0n,
      max: MAX_ATOMIC,
      name: "tax_atomic",
    });
  } catch (err) {
    errors.push(err.message);
  }

  try {
    shipping = parseExactBigInt(receipt.shipping_atomic ?? 0n, {
      min: 0n,
      max: MAX_ATOMIC,
      name: "shipping_atomic",
    });
  } catch (err) {
    errors.push(err.message);
  }

  try {
    fee = parseExactBigInt(receipt.fee_atomic ?? 0n, {
      min: 0n,
      max: MAX_ATOMIC,
      name: "fee_atomic",
    });
  } catch (err) {
    errors.push(err.message);
  }

  try {
    discount = parseExactBigInt(receipt.discount_atomic ?? 0n, {
      min: 0n,
      max: MAX_ATOMIC,
      name: "discount_atomic",
    });
  } catch (err) {
    errors.push(err.message);
  }

  try {
    total = parseExactBigInt(receipt.total_atomic, {
      min: MIN_ATOMIC,
      max: MAX_ATOMIC,
      name: "total_atomic",
    });
    const expectedTotal = subtotal + tax + shipping + fee - discount;
    if (expectedTotal < MIN_ATOMIC || expectedTotal > MAX_ATOMIC) {
      errors.push(`Recomputed total (${expectedTotal}) out of range 1..=MAX_ATOMIC`);
    } else if (total !== expectedTotal) {
      errors.push(
        `total_atomic (${total}) != subtotal + tax + shipping + fee - discount (${expectedTotal})`,
      );
    }
  } catch (err) {
    errors.push(err.message);
  }

  // Optional payout splits must sum exactly to total_atomic
  if (receipt.payout_splits !== undefined) {
    if (!Array.isArray(receipt.payout_splits) || receipt.payout_splits.length === 0) {
      errors.push("payout_splits must be a non-empty array when provided");
    } else {
      let splitSum = 0n;
      for (let i = 0; i < receipt.payout_splits.length; i++) {
        const sp = receipt.payout_splits[i];
        if (!sp || typeof sp !== "object") {
          errors.push(`payout_splits[${i}] must be an object`);
          continue;
        }
        try {
          const amt = parseExactBigInt(sp.amount_atomic, {
            min: 0n,
            max: MAX_ATOMIC,
            name: `payout_splits[${i}].amount_atomic`,
          });
          splitSum += amt;
        } catch (err) {
          errors.push(err.message);
        }
      }
      if (splitSum !== total) {
        errors.push(`payout_splits sum (${splitSum}) != total_atomic (${total})`);
      }
    }
  }

  // Selective-disclosure RFC 9162 Merkle inclusion proof
  let computedRoot = "";
  const proof = receipt.merkle_proof;
  if (!proof || typeof proof !== "object" || Array.isArray(proof)) {
    errors.push("merkle_proof is required and must be an object");
  } else {
    if (!isCanonicalLowerHex(proof.chain_hash, 32)) {
      errors.push("merkle_proof.chain_hash must be a canonical 64-char lowercase hex digest");
    } else if (!isCanonicalLowerHex(proof.checkpoint_root, 32)) {
      errors.push("merkle_proof.checkpoint_root must be a canonical 64-char lowercase hex digest");
    } else {
      const computedLeaf = leafHash(proof.chain_hash);
      const res = verifyInclusionPath({
        index: proof.index,
        count: proof.count,
        leafHash: computedLeaf,
        path: proof.path,
        expectedRoot: proof.checkpoint_root,
      });
      if (!res.valid) {
        errors.push(res.error);
      } else {
        computedRoot = res.root;
        if (options.trustedRoots !== undefined) {
          const trustedSet =
            options.trustedRoots instanceof Set
              ? options.trustedRoots
              : new Set(options.trustedRoots);
          if (!trustedSet.has(computedRoot)) {
            errors.push("Verified checkpoint_root is not in trustedRoots");
          }
        }
      }
    }
  }

  if (errors.length > 0) {
    return { valid: false, errors };
  }

  return {
    valid: true,
    receiptId,
    totalAtomic: total,
    computedRoot,
  };
}

/**
 * Neutralize spreadsheet formula injection (CSV/Excel/Calc/Sheets), including
 * leading whitespace and Unicode format/control bypasses (BOM `\uFEFF`, ZWSP `\u200B`,
 * bidi overrides).
 *
 * Matches `contrib/mastercoin/merchant-bridge/merchant_bridge.py::sanitize_csv_cell`.
 * @param {unknown} value
 * @returns {string}
 */
export function sanitizeCsvCell(value) {
  const raw = value === null || value === undefined ? "" : String(value);
  // Strip Unicode format/private/unassigned chars (Cf, Co, Cn)
  const stripped = raw.replace(UNICODE_FORMAT_RE, "");
  // Replace ASCII/C0/C1 control chars and tabs/newlines with space
  let collapsed = "";
  for (let i = 0; i < stripped.length; i++) {
    const code = stripped.charCodeAt(i);
    if (
      code < 0x20 ||
      code === 0x7f ||
      (code >= 0x80 && code <= 0x9f)
    ) {
      collapsed += " ";
    } else {
      collapsed += stripped[i];
    }
  }
  const trimmed = collapsed.trimStart();
  if (trimmed.length > 0 && FORMULA_PREFIXES.has(trimmed[0])) {
    return "'" + collapsed;
  }
  return collapsed;
}

/**
 * Format a single CSV row using RFC 4180 quoting after applying `sanitizeCsvCell`.
 * @param {unknown[]} cells
 * @returns {string}
 */
export function formatCsvRow(cells) {
  return cells
    .map((cell) => {
      const safe = sanitizeCsvCell(cell);
      if (safe.includes(",") || safe.includes('"') || safe.includes("\n") || safe.includes("\r")) {
        return '"' + safe.replace(/"/g, '""') + '"';
      }
      return safe;
    })
    .join(",");
}

export const RECEIPT_CSV_HEADERS = Object.freeze([
  "receipt_id",
  "timestamp_unix",
  "network",
  "seller_pubkey",
  "asset",
  "subtotal_atomic",
  "tax_atomic",
  "shipping_atomic",
  "fee_atomic",
  "discount_atomic",
  "total_atomic",
  "checkpoint_root",
  "memo",
]);

/**
 * Export an array of commerce receipts to CSV with strict formula-injection neutralization.
 * @param {object[]} receipts
 * @returns {string}
 */
export function exportReceiptsToCsv(receipts) {
  if (!Array.isArray(receipts)) {
    throw new TypeError("receipts must be an array");
  }
  const lines = [formatCsvRow(RECEIPT_CSV_HEADERS)];
  for (const r of receipts) {
    lines.push(
      formatCsvRow([
        r.receipt_id ?? "",
        r.timestamp_unix ?? "",
        r.network ?? "",
        r.seller_pubkey ?? "",
        r.asset ?? "",
        r.subtotal_atomic !== undefined ? String(r.subtotal_atomic) : "",
        r.tax_atomic !== undefined ? String(r.tax_atomic) : "0",
        r.shipping_atomic !== undefined ? String(r.shipping_atomic) : "0",
        r.fee_atomic !== undefined ? String(r.fee_atomic) : "0",
        r.discount_atomic !== undefined ? String(r.discount_atomic) : "0",
        r.total_atomic !== undefined ? String(r.total_atomic) : "",
        r.merkle_proof?.checkpoint_root ?? "",
        r.memo ?? "",
      ]),
    );
  }
  return lines.join("\n") + "\n";
}
