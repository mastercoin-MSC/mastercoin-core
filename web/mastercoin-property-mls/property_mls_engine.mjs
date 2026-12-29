// Mastercoin Property Dossier & Decentralized Open MLS — Pure Protocol Logic Engine
// Zero external dependencies. Mirrors `rust/crates/mastercoin-escrow/src/property_mls.rs`
// and `rust/crates/mastercoin-wire/src/ductor_anchor.rs` verbatim.

// ============================================================================
// Protocol Constants & Bounds (exact parity with Rust L1/escrow crates)
// ============================================================================

export const PROPERTY_DOSSIER_VERSION = 1;
export const DCAN_MAGIC = Object.freeze([0x44, 0x43, 0x41, 0x4e]); // "DCAN"
export const DCAN_VERSION = 1;
export const DCAN_ANCHOR_BYTES = 65;

export const PROPERTY_DOSSIER_DCAN_PROFILE = 'mastercoin-property-dossier/v1';
export const MLS_DCAN_PROFILE = 'mastercoin-open-mls/v1';
export const DUCTOR_SELECTIVE_PROFILE_V1 = 'ledger-selective-receipt-v1';
export const DUCTOR_BATCH_PROFILE_V1 = 'receipt-batch/v1';

export const PROPERTY_MLS_MAX_OMNI_ATOMIC = 9223372036854775807n; // i64::MAX
export const MAX_DOSSIER_EVENTS_PER_VAULT = 2048;
export const MAX_DOSSIER_DISCLOSED_EVENTS = 64;
export const MAX_MLS_LISTINGS = 4096;
export const MAX_DUCTOR_WITNESS_WINDOW = 50000;
export const MAX_RECOVERY_RECIPIENTS = 16;

export const MAX_BROKER_FEE_BPS = 500; // 5.00% hard cap per broker side
export const MAX_TITLE_FEE_BPS = 300;  // 3.00% hard cap for title/escrow
export const MLS_CUT_BPS = 0;          // 0% MLS platform cut invariant

export const PROPERTY_HEALTH_BASE_BPS = 5000;

export const MAX_MLS_LISTING_TTL_SECS = 365 * 86400;        // 365 days
export const MAX_SHOWING_PASS_TTL_SECS = 7 * 86400;         // 7 days
export const MAX_UNDERWRITING_PACKET_TTL_SECS = 30 * 86400; // 30 days
export const MAX_VAULT_ID_BYTES = 128;
export const MAX_PARCEL_ID_BYTES = 128;
export const MAX_TEXT_FIELD_BYTES = 512;

export const VAULT_STATUSES = Object.freeze([
  'Active',
  'Disputed',
  'Split',
  'Merged',
  'Cancelled',
]);

export const SUPPORTED_NETWORKS = Object.freeze(['mainnet', 'signet', 'regtest']);

// Exact 6 PersonalRecord kinds (`property_mls.rs:245-252`) — NEVER exported or transferred
export const PERSONAL_RECORD_KINDS = Object.freeze([
  'BirthRecord',
  'MedicalSummary',
  'EducationCredential',
  'PersonalInsurancePolicy',
  'FinancialAccountRef',
  'EstateDirective',
]);

// Exact 9 PropertyAsset kinds (`property_mls.rs:254-263`) — transferable property history
export const PROPERTY_ASSET_KINDS = Object.freeze([
  'DeedAndTitle',
  'SurveyAndParcel',
  'PermitAndInspection',
  'RenovationAndUpgrade',
  'ApplianceAndSystemInstall',
  'MaintenanceEvent',
  'HomeInsurancePolicy',
  'InsuranceClaim',
  'DisasterInventorySnapshot',
]);

export const DOSSIER_VERIFIER_ROLES = Object.freeze([
  'CountyRecorder',
  'LicensedInspector',
  'LicensedContractor',
  'Insurer',
  'HealthcareProvider',
  'Manufacturer',
  'Appraiser',
]);

export const CONTINGENCY_KINDS = Object.freeze([
  'InspectionCleared',
  'AppraisalCleared',
  'FinancingCleared',
  'TitleAndLienCleared',
]);

export const CONTINGENCY_TYPES = CONTINGENCY_KINDS;

const GENESIS_CHAIN_HASH_HEX = '0'.repeat(64);

// Null-terminated domain separation tags (verbatim from `property_mls.rs`)
const PROPERTY_DOSSIER_EVENT_CHAIN_DOMAIN = 'Mastercoin/PropertyDossierEventChain/v1\0';
const MLS_REGISTRY_LEAF_DOMAIN = 'Mastercoin/MlsRegistryLeaf/v1\0';
const MLS_CLOSING_DIGEST_DOMAIN = 'Mastercoin/MlsClosingSettlement/v1\0';
const RFC9162_LEAF_LABEL = '\x00msc-chain-hash-v1\n';

const PERSONAL_KIND_LOWER_SET = new Set([
  ...PERSONAL_RECORD_KINDS.map((k) => k.toLowerCase()),
  // Legacy / alias personal kinds blocked by privacy firewall
  'birth',
  'birthorvitalrecord',
  'medical',
  'medicalrecord',
  'education',
  'personaltaxrecord',
  'estate',
  'personalrecord',
  'personal_record',
]);

const PROPERTY_KIND_SET = new Set(PROPERTY_ASSET_KINDS);
const PERSONAL_KIND_SET = new Set(PERSONAL_RECORD_KINDS);
const VAULT_STATUS_SET = new Set(VAULT_STATUSES);
const NETWORK_SET = new Set(SUPPORTED_NETWORKS);
const VERIFIER_ROLE_SET = new Set(DOSSIER_VERIFIER_ROLES);
const CONTINGENCY_SET = new Set(CONTINGENCY_KINDS);

const PII_SENTINEL_KEYS = new Set([
  'ssn',
  'socialsecuritynumber',
  'dob',
  'dateofbirth',
  'birthdate',
  'medical',
  'medicalrecord',
  'medicalsummary',
  'diagnosis',
  'passport',
  'passportnumber',
  'taxid',
  'ein',
  'bankaccount',
  'routingnumber',
  'personalrecord',
  'estatedirective',
]);

// ============================================================================
// Pure-JS FIPS 180-4 SHA-256 & Encoding Helpers (zero external dependencies)
// ============================================================================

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

const TEXT_ENCODER = new TextEncoder();

export function utf8Bytes(str) {
  if (typeof str !== 'string') {
    throw new Error('utf8Bytes requires a string');
  }
  return TEXT_ENCODER.encode(str);
}

export function concatBytes(...chunks) {
  let total = 0;
  for (const c of chunks) {
    if (!(c instanceof Uint8Array)) {
      throw new Error('concatBytes expects Uint8Array chunks');
    }
    total += c.length;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.length;
  }
  return out;
}

export function bytesToHex(bytes) {
  if (!(bytes instanceof Uint8Array)) {
    throw new Error('bytesToHex expects Uint8Array');
  }
  let hex = '';
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

export function hexToBytes(hex, expectedBytes = null) {
  if (typeof hex !== 'string') {
    throw new Error('hexToBytes expects a hex string');
  }
  const clean = hex.startsWith('0x') || hex.startsWith('0X') ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error('invalid hex string');
  }
  const byteLen = clean.length / 2;
  if (expectedBytes !== null && byteLen !== expectedBytes) {
    throw new Error(`expected ${expectedBytes} bytes, got ${byteLen}`);
  }
  const out = new Uint8Array(byteLen);
  for (let i = 0; i < byteLen; i += 1) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function rotr32(x, n) {
  return ((x >>> n) | (x << (32 - n))) >>> 0;
}

/**
 * Pure-JS FIPS 180-4 SHA-256 returning a 32-byte Uint8Array.
 */
export function sha256Bytes(input) {
  const data = typeof input === 'string' ? utf8Bytes(input) : input;
  if (!(data instanceof Uint8Array)) {
    throw new Error('sha256Bytes expects Uint8Array or string');
  }

  const bitLen = BigInt(data.length) * 8n;
  const rem = (data.length + 9) % 64;
  const padLen = rem === 0 ? 0 : 64 - rem;
  const padded = new Uint8Array(data.length + 1 + padLen + 8);
  padded.set(data, 0);
  padded[data.length] = 0x80;
  const dv = new DataView(padded.buffer);
  dv.setBigUint64(padded.length - 8, bitLen, false);

  let h0 = SHA256_IV[0];
  let h1 = SHA256_IV[1];
  let h2 = SHA256_IV[2];
  let h3 = SHA256_IV[3];
  let h4 = SHA256_IV[4];
  let h5 = SHA256_IV[5];
  let h6 = SHA256_IV[6];
  let h7 = SHA256_IV[7];

  const w = new Uint32Array(64);
  for (let offset = 0; offset < padded.length; offset += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = dv.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const s0 = (rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3)) >>> 0;
      const s1 = (rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10)) >>> 0;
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

    for (let i = 0; i < 64; i += 1) {
      const S1 = (rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25)) >>> 0;
      const ch = ((e & f) ^ ((~e >>> 0) & g)) >>> 0;
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = (rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22)) >>> 0;
      const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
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

export function sha256Hex(input) {
  return bytesToHex(sha256Bytes(input));
}

function ctEqualBytes(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

function encodeU32BE(n) {
  const buf = new Uint8Array(4);
  new DataView(buf.buffer).setUint32(0, n, false);
  return buf;
}

function encodeU64BE(n) {
  const buf = new Uint8Array(8);
  new DataView(buf.buffer).setBigUint64(0, BigInt(n), false);
  return buf;
}

function encodeLpStr(str) {
  const b = utf8Bytes(str);
  return concatBytes(encodeU32BE(b.length), b);
}

// ============================================================================
// Strict Validation Helpers
// ============================================================================

export function isValidCompressedPubkey(pk) {
  return typeof pk === 'string' && /^(02|03)[0-9a-fA-F]{64}$/.test(pk);
}

export function normalizeCompressedPubkey(pk, field = 'pubkey') {
  if (!isValidCompressedPubkey(pk)) {
    throw new Error(`${field} must be a 33-byte compressed hex pubkey (02/03 + 64 hex)`);
  }
  return pk.toLowerCase();
}

export function isCanonicalHash32Hex(h) {
  return typeof h === 'string' && /^[0-9a-f]{64}$/.test(h);
}

function normalizeNonZeroHash32Hex(h, field = 'hash32') {
  if (typeof h !== 'string' || !/^[0-9a-fA-F]{64}$/.test(h)) {
    throw new Error(`${field} must be 64 hex characters (32 bytes)`);
  }
  const lower = h.toLowerCase();
  if (lower === GENESIS_CHAIN_HASH_HEX) {
    throw new Error(`${field} must be non-zero`);
  }
  return lower;
}

function validateCleanString(field, val, maxBytes = MAX_TEXT_FIELD_BYTES) {
  if (typeof val !== 'string') {
    throw new Error(`${field} must be a string`);
  }
  if (val.trim().length === 0) {
    throw new Error(`${field} must be non-empty`);
  }
  if (/[\u0000-\u001f\u007f-\u009f]/.test(val)) {
    throw new Error(`${field} must not contain control characters`);
  }
  if (utf8Bytes(val).length > maxBytes) {
    throw new Error(`${field} exceeds ${maxBytes} bytes`);
  }
  return val;
}

function validateNetwork(network) {
  if (typeof network !== 'string' || !NETWORK_SET.has(network)) {
    throw new Error(`unsupported network '${String(network)}' (expected mainnet, signet, or regtest)`);
  }
  return network;
}

function validateVaultStatus(status) {
  if (typeof status !== 'string' || !VAULT_STATUS_SET.has(status)) {
    throw new Error(`invalid vaultStatus '${String(status)}'`);
  }
  return status;
}

export function validateGeohash(geohash) {
  if (typeof geohash !== 'string' || !/^[0-9bcdefghjkmnpqrstuvwxyz]{4,12}$/.test(geohash)) {
    throw new Error('geohash must be 4..=12 lowercase geohash base32 characters');
  }
  return geohash;
}

function validateStrictIntRange(field, val, min, max) {
  if (typeof val !== 'number' || !Number.isInteger(val) || val < min || val > max) {
    throw new Error(`${field} must be an integer in ${min}..=${max}`);
  }
  return val;
}

function validatePositiveUnix(field, val) {
  if (typeof val !== 'number' || !Number.isInteger(val) || val <= 0 || val > Number.MAX_SAFE_INTEGER) {
    throw new Error(`${field} must be a positive integer unix timestamp`);
  }
  return val;
}

function validateAtomicBigInt(field, val, min = 1n, max = PROPERTY_MLS_MAX_OMNI_ATOMIC) {
  if (typeof val !== 'bigint') {
    throw new Error(`${field} must be a BigInt atomic amount`);
  }
  if (val < min || val > max) {
    throw new Error(`${field} out of range (${min}..=${max})`);
  }
  return val;
}

// ============================================================================
// RFC 9162 §2.1 Ordered Non-Padded Merkle Tree (`receipt_merkle.rs` parity)
// ============================================================================

export function rfc9162Split(count) {
  if (!Number.isInteger(count) || count < 2) {
    throw new Error(`rfc9162Split requires integer count >= 2, got ${count}`);
  }
  let k = 1;
  while (k * 2 < count) {
    k *= 2;
  }
  return k;
}

export function rfc9162LeafHash(chainHashHex) {
  if (!isCanonicalHash32Hex(chainHashHex)) {
    throw new Error('rfc9162LeafHash requires 64 lowercase hex characters');
  }
  return sha256Bytes(concatBytes(utf8Bytes(RFC9162_LEAF_LABEL), utf8Bytes(chainHashHex)));
}

export function rfc9162NodeHash(leftBytes, rightBytes) {
  if (!(leftBytes instanceof Uint8Array) || leftBytes.length !== 32) {
    throw new Error('left node hash must be 32 bytes');
  }
  if (!(rightBytes instanceof Uint8Array) || rightBytes.length !== 32) {
    throw new Error('right node hash must be 32 bytes');
  }
  return sha256Bytes(concatBytes(new Uint8Array([0x01]), leftBytes, rightBytes));
}

function merkleRootFromLeaves(leaves) {
  if (leaves.length === 1) {
    return leaves[0];
  }
  const k = rfc9162Split(leaves.length);
  const left = merkleRootFromLeaves(leaves.slice(0, k));
  const right = merkleRootFromLeaves(leaves.slice(k));
  return rfc9162NodeHash(left, right);
}

function merklePathFromLeaves(leaves, index) {
  if (leaves.length === 1) {
    return [];
  }
  const k = rfc9162Split(leaves.length);
  if (index < k) {
    const p = merklePathFromLeaves(leaves.slice(0, k), index);
    p.push(bytesToHex(merkleRootFromLeaves(leaves.slice(k))));
    return p;
  }
  const p = merklePathFromLeaves(leaves.slice(k), index - k);
  p.push(bytesToHex(merkleRootFromLeaves(leaves.slice(0, k))));
  return p;
}

export function computeRfc9162MerkleRoot(chainHashesHex) {
  if (!Array.isArray(chainHashesHex) || chainHashesHex.length === 0 || chainHashesHex.length > MAX_DUCTOR_WITNESS_WINDOW) {
    throw new Error(`Merkle window must have 1..=${MAX_DUCTOR_WITNESS_WINDOW} chain hashes`);
  }
  const leaves = chainHashesHex.map((h) => rfc9162LeafHash(h));
  return merkleRootFromLeaves(leaves);
}

export function computeRfc9162InclusionPath(chainHashesHex, index) {
  if (!Array.isArray(chainHashesHex) || chainHashesHex.length === 0 || chainHashesHex.length > MAX_DUCTOR_WITNESS_WINDOW) {
    throw new Error(`Merkle window must have 1..=${MAX_DUCTOR_WITNESS_WINDOW} chain hashes`);
  }
  validateStrictIntRange('index', index, 0, chainHashesHex.length - 1);
  const leaves = chainHashesHex.map((h) => rfc9162LeafHash(h));
  return merklePathFromLeaves(leaves, index);
}

function reconstructPathRoot(index, count, leafBytes, pathHex) {
  if (count === 1 && pathHex.length === 0) {
    return leafBytes;
  }
  if (count === 1 || pathHex.length === 0) {
    throw new Error('invalid RFC 9162 inclusion path length');
  }
  const lastIdx = pathHex.length - 1;
  const sibHex = pathHex[lastIdx];
  if (!isCanonicalHash32Hex(sibHex)) {
    throw new Error('invalid RFC 9162 Merkle sibling hex');
  }
  const siblingBytes = hexToBytes(sibHex, 32);
  const k = rfc9162Split(count);
  if (index < k) {
    const inner = reconstructPathRoot(index, k, leafBytes, pathHex.slice(0, lastIdx));
    return rfc9162NodeHash(inner, siblingBytes);
  }
  const inner = reconstructPathRoot(index - k, count - k, leafBytes, pathHex.slice(0, lastIdx));
  return rfc9162NodeHash(siblingBytes, inner);
}

export function verifyRfc9162InclusionPath(index, count, chainHashHex, pathHex, expectedRootHex) {
  if (!Number.isInteger(count) || count < 1 || count > MAX_DUCTOR_WITNESS_WINDOW) {
    return false;
  }
  if (!Number.isInteger(index) || index < 0 || index >= count) {
    return false;
  }
  if (!Array.isArray(pathHex) || !isCanonicalHash32Hex(expectedRootHex)) {
    return false;
  }
  try {
    const leaf = rfc9162LeafHash(chainHashHex);
    const computed = reconstructPathRoot(index, count, leaf, pathHex);
    return ctEqualBytes(computed, hexToBytes(expectedRootHex, 32));
  } catch {
    return false;
  }
}

// ============================================================================
// 65-Byte Bitcoin L1 DuctorL1Anchor (`DCAN` v1, exact `ductor_anchor.rs` layout)
// ============================================================================

/**
 * Exact 16-byte `ductor_profile_digest` from `ductor_anchor.rs:229-236`:
 * `SHA-256(profile_name)[0..16]`.
 */
export function ductorProfileDigest(profileName) {
  validateCleanString('profileName', profileName, 256);
  return sha256Bytes(utf8Bytes(profileName)).slice(0, 16);
}

function profileEntryCap(profileName) {
  if (profileName === PROPERTY_DOSSIER_DCAN_PROFILE) {
    return MAX_DOSSIER_EVENTS_PER_VAULT;
  }
  if (profileName === MLS_DCAN_PROFILE) {
    return MAX_MLS_LISTINGS;
  }
  return MAX_DUCTOR_WITNESS_WINDOW;
}

/**
 * Encodes a canonical 65-byte Bitcoin L1 `DCAN` v1 anchor:
 * `[0..4]="DCAN" | [4]=1 | [5..13]=epochSeq(u64 BE) | [13..17]=entryCount(u32 BE) |
 *  [17..49]=merkleRoot(32B) | [49..65]=profileDigest(16B)`.
 */
export function encodeDcanAnchor({
  epochSeq,
  entryCount,
  merkleRoot,
  profile = PROPERTY_DOSSIER_DCAN_PROFILE,
} = {}) {
  const epochBig = typeof epochSeq === 'bigint'
    ? epochSeq
    : (typeof epochSeq === 'number' && Number.isInteger(epochSeq) ? BigInt(epochSeq) : null);
  if (epochBig === null || epochBig < 1n || epochBig > 0xffffffffffffffffn) {
    throw new Error('DCAN epochSeq must be an integer >= 1 (u64)');
  }

  const maxEntries = profileEntryCap(profile);
  validateStrictIntRange('entryCount', entryCount, 1, maxEntries);

  let rootBytes;
  if (merkleRoot instanceof Uint8Array) {
    if (merkleRoot.length !== 32) {
      throw new Error('DCAN merkleRoot must be exactly 32 bytes');
    }
    rootBytes = new Uint8Array(merkleRoot);
  } else if (typeof merkleRoot === 'string') {
    rootBytes = hexToBytes(normalizeNonZeroHash32Hex(merkleRoot, 'merkleRoot'), 32);
  } else {
    throw new Error('DCAN merkleRoot must be a 32-byte Uint8Array or 64-char hex string');
  }
  if (rootBytes.every((b) => b === 0)) {
    throw new Error('DCAN merkleRoot must not be all zeros');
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

/**
 * Strictly decodes and validates a 65-byte `DCAN` v1 anchor.
 * Rejects non-Uint8Array, wrong length, wrong magic, wrong version,
 * zero epochSeq/entryCount/merkleRoot, out-of-cap entryCount, or wrong profileDigest.
 */
export function decodeDcanAnchor(bytes, expectedProfile = null) {
  if (!(bytes instanceof Uint8Array)) {
    throw new Error('DCAN anchor must be a Uint8Array');
  }
  if (bytes.length !== DCAN_ANCHOR_BYTES) {
    throw new Error(`DCAN anchor must be exactly ${DCAN_ANCHOR_BYTES} bytes, got ${bytes.length}`);
  }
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
    throw new Error('DCAN epochSeq must be >= 1');
  }
  const maxEntries = expectedProfile !== null ? profileEntryCap(expectedProfile) : MAX_DUCTOR_WITNESS_WINDOW;
  if (entryCount < 1 || entryCount > maxEntries) {
    throw new Error(`DCAN entryCount must be in 1..=${maxEntries}, got ${entryCount}`);
  }
  if (merkleRoot.every((b) => b === 0)) {
    throw new Error('DCAN merkleRoot must not be all zeros');
  }

  if (expectedProfile !== null) {
    const expectedDigest = ductorProfileDigest(expectedProfile);
    if (!ctEqualBytes(profileDigest, expectedDigest)) {
      throw new Error(`DCAN profileDigest does not match expected profile '${expectedProfile}'`);
    }
  }

  return {
    magic: 'DCAN',
    version: DCAN_VERSION,
    epochSeq,
    entryCount,
    merkleRootHex: bytesToHex(merkleRoot),
    profileDigestHex: bytesToHex(profileDigest),
    profile: expectedProfile,
    sizeBytes: DCAN_ANCHOR_BYTES,
  };
}

export function validateDcanAnchor(bytes, expectedProfile = null) {
  try {
    decodeDcanAnchor(bytes, expectedProfile);
    return true;
  } catch {
    return false;
  }
}

export function dcanAnchorBadge(bytes, expectedProfile = null) {
  const decoded = decodeDcanAnchor(bytes, expectedProfile);
  return {
    label: 'DCAN',
    version: decoded.version,
    sizeBytes: DCAN_ANCHOR_BYTES,
    anchored: true,
    epochSeq: decoded.epochSeq,
    entryCount: decoded.entryCount,
    merkleRootHex: decoded.merkleRootHex,
    profileDigestHex: decoded.profileDigestHex,
    hex: bytesToHex(bytes),
  };
}

// ============================================================================
// Pillar 1 — Sovereign Personal & Property Dossier + Privacy Firewall
// ============================================================================

export function getDossierScope(kind) {
  if (typeof kind !== 'string') {
    throw new Error('event kind must be a string');
  }
  if (PERSONAL_KIND_SET.has(kind)) {
    return 'PersonalRecord';
  }
  if (PROPERTY_KIND_SET.has(kind)) {
    return 'PropertyAsset';
  }
  throw new Error(`unknown DossierEventKind: ${kind}`);
}

export function isPersonalRecord(record) {
  if (!record || typeof record !== 'object') {
    return false;
  }
  if (typeof record.kind === 'string' && PERSONAL_KIND_LOWER_SET.has(record.kind.toLowerCase())) {
    return true;
  }
  if (typeof record.scope === 'string' && record.scope.toLowerCase().replace(/_/g, '') === 'personalrecord') {
    return true;
  }
  return false;
}

export function isPropertyAsset(record) {
  return !!record && typeof record === 'object' && typeof record.kind === 'string' && PROPERTY_KIND_SET.has(record.kind);
}

/**
 * Cycle-safe, case-insensitive privacy firewall rejecting any PersonalRecord kind,
 * PersonalRecord scope, or PII sentinel fields anywhere inside an outbound structure.
 */
export function assertNoPersonalRecords(value, path = 'packet', visited = new WeakSet()) {
  if (value === null || value === undefined || typeof value !== 'object') {
    return true;
  }
  if (visited.has(value)) {
    return true;
  }
  visited.add(value);

  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      assertNoPersonalRecords(value[i], `${path}[${i}]`, visited);
    }
    return true;
  }

  if (value instanceof Uint8Array) {
    return true;
  }

  if (isPersonalRecord(value)) {
    throw new Error(`PersonalRecord leak blocked at ${path}: ${String(value.kind ?? value.scope)}`);
  }

  for (const [k, v] of Object.entries(value)) {
    const keyLower = k.toLowerCase();
    const keyNorm = keyLower.replace(/[_\-\s]/g, '');
    if (PII_SENTINEL_KEYS.has(keyNorm) && v !== undefined) {
      throw new Error(`PII sentinel key '${k}' blocked at ${path}.${k}`);
    }
    if ((keyNorm === 'personalrecords') && v !== undefined) {
      if (Array.isArray(v)) {
        if (v.length > 0) {
          throw new Error(`PersonalRecord leak blocked at ${path}.${k}`);
        }
      } else if (v !== null) {
        throw new Error(`PersonalRecord leak blocked at ${path}.${k}`);
      }
    }
    assertNoPersonalRecords(v, `${path}.${k}`, visited);
  }
  return true;
}

function computeEventChainHash({
  seq,
  prevChainHash,
  eventId,
  vaultId,
  network,
  ownerPubkey,
  kind,
  scope,
  contentDigest,
  timestampUnix,
  verifierPubkey,
}) {
  const parts = [
    utf8Bytes(PROPERTY_DOSSIER_EVENT_CHAIN_DOMAIN),
    new Uint8Array([PROPERTY_DOSSIER_VERSION]),
    encodeU64BE(seq),
    hexToBytes(prevChainHash, 32),
    encodeLpStr(eventId),
    encodeLpStr(vaultId),
    encodeLpStr(network),
    hexToBytes(ownerPubkey, 33),
    encodeLpStr(kind),
    encodeLpStr(scope),
    hexToBytes(contentDigest, 32),
    encodeU64BE(timestampUnix),
    verifierPubkey ? concatBytes(new Uint8Array([0x01]), hexToBytes(verifierPubkey, 33)) : new Uint8Array([0x00]),
  ];
  return sha256Hex(concatBytes(...parts));
}

export function createPropertyVault({
  vaultId,
  ownerPubkey,
  network = 'mainnet',
  status = 'Active',
  legalHoldActive = false,
  recoveryRecipients = [],
} = {}) {
  validateCleanString('vaultId', vaultId, MAX_VAULT_ID_BYTES);
  const owner = normalizeCompressedPubkey(ownerPubkey, 'ownerPubkey');
  validateNetwork(network);
  validateVaultStatus(status);
  if (typeof legalHoldActive !== 'boolean') {
    throw new Error('legalHoldActive must be a boolean');
  }
  if (!Array.isArray(recoveryRecipients) || recoveryRecipients.length > MAX_RECOVERY_RECIPIENTS) {
    throw new Error(`recoveryRecipients must be an array of 0..=${MAX_RECOVERY_RECIPIENTS} pubkeys`);
  }
  const seen = new Set();
  const normalizedRecipients = [];
  for (const r of recoveryRecipients) {
    const pk = normalizeCompressedPubkey(r, 'recoveryRecipient');
    if (pk === owner) {
      throw new Error('recovery recipient must differ from ownerPubkey');
    }
    if (seen.has(pk)) {
      throw new Error('duplicate recovery recipient');
    }
    seen.add(pk);
    normalizedRecipients.push(pk);
  }
  return {
    type: 'PropertyVault',
    vaultId,
    network,
    ownerPubkey: owner,
    priorControllers: [],
    status,
    legalHoldActive,
    recoveryRecipients: normalizedRecipients,
    listings: [],
  };
}

export function createPropertyDossier({
  id,
  vaultId,
  propertyId,
  ownerPubkey,
  network = 'mainnet',
  vaultStatus = 'Active',
  legalHoldActive = false,
  lineageParentRoot = null,
} = {}) {
  const resolvedVaultId = vaultId ?? propertyId;
  validateCleanString('id', id, MAX_VAULT_ID_BYTES);
  validateCleanString('vaultId', resolvedVaultId, MAX_VAULT_ID_BYTES);
  const owner = normalizeCompressedPubkey(ownerPubkey, 'ownerPubkey');
  validateNetwork(network);
  validateVaultStatus(vaultStatus);
  if (typeof legalHoldActive !== 'boolean') {
    throw new Error('legalHoldActive must be a boolean');
  }
  const normalizedLineage = lineageParentRoot === null
    ? null
    : normalizeNonZeroHash32Hex(lineageParentRoot, 'lineageParentRoot');

  return {
    type: 'PropertyDossier',
    version: PROPERTY_DOSSIER_VERSION,
    id,
    vaultId: resolvedVaultId,
    propertyId: propertyId ?? resolvedVaultId,
    network,
    ownerPubkey: owner,
    vaultStatus,
    legalHoldActive,
    lineageParentRoot: normalizedLineage,
    priorPropertyEvents: [],
    events: [],
    // Partitioned convenience views kept in sync
    personalRecords: [],
    propertyAssets: [],
  };
}

function addDossierEventInternal(dossier, input, requiredScope = null) {
  if (!dossier || dossier.type !== 'PropertyDossier') {
    throw new Error('valid PropertyDossier required');
  }
  if (!input || typeof input !== 'object') {
    throw new Error('event object required');
  }
  if (dossier.events.length >= MAX_DOSSIER_EVENTS_PER_VAULT) {
    throw new Error(`dossier exceeds MAX_DOSSIER_EVENTS_PER_VAULT (${MAX_DOSSIER_EVENTS_PER_VAULT})`);
  }

  const scope = getDossierScope(input.kind);
  if (requiredScope !== null && scope !== requiredScope) {
    throw new Error(`scope partition violation: ${input.kind} is ${scope}, expected ${requiredScope}`);
  }

  const seq = dossier.events.length + 1;
  const eventId = input.eventId !== undefined
    ? validateCleanString('eventId', input.eventId, 128)
    : `evt-${dossier.id}-${seq}`;

  const seenIds = new Set([
    ...dossier.priorPropertyEvents.map((e) => e.eventId),
    ...dossier.events.map((e) => e.eventId),
  ]);
  if (seenIds.has(eventId)) {
    throw new Error(`duplicate eventId '${eventId}' in dossier`);
  }

  const title = validateCleanString('title', input.title ?? input.kind, MAX_TEXT_FIELD_BYTES);
  const timestampUnix = input.timestampUnix !== undefined
    ? validatePositiveUnix('timestampUnix', input.timestampUnix)
    : Math.floor(Date.now() / 1000);

  const ownerPubkey = input.ownerPubkey !== undefined
    ? normalizeCompressedPubkey(input.ownerPubkey, 'ownerPubkey')
    : dossier.ownerPubkey;
  if (ownerPubkey !== dossier.ownerPubkey) {
    throw new Error('event ownerPubkey must match dossier.ownerPubkey');
  }

  let verifierPubkey = null;
  let verifierSignature = null;
  let verifierRole = null;
  if (input.verifierPubkey !== undefined && input.verifierPubkey !== null && input.verifierPubkey !== '') {
    verifierPubkey = normalizeCompressedPubkey(input.verifierPubkey, 'verifierPubkey');
    if (verifierPubkey === ownerPubkey) {
      throw new Error('verifierPubkey must differ from ownerPubkey (no self-countersignature)');
    }
    verifierSignature = validateCleanString('verifierSignature', input.verifierSignature, 512);
    if (input.verifierRole !== undefined && input.verifierRole !== null) {
      if (!VERIFIER_ROLE_SET.has(input.verifierRole)) {
        throw new Error(`invalid verifierRole '${String(input.verifierRole)}'`);
      }
      verifierRole = input.verifierRole;
    }
  } else if (input.verifierSignature) {
    throw new Error('verifierSignature provided without verifierPubkey');
  }

  let replacementValueAtomic = 0n;
  if (input.replacementValueAtomic !== undefined && input.replacementValueAtomic !== null) {
    replacementValueAtomic = validateAtomicBigInt('replacementValueAtomic', input.replacementValueAtomic, 0n);
  }

  const contentDigest = input.contentDigest !== undefined
    ? normalizeNonZeroHash32Hex(input.contentDigest, 'contentDigest')
    : sha256Hex(`${dossier.vaultId}|${eventId}|${input.kind}|${title}|${timestampUnix}`);

  const prevChainHash = dossier.events.length === 0
    ? GENESIS_CHAIN_HASH_HEX
    : dossier.events[dossier.events.length - 1].eventChainHash;

  const eventChainHash = computeEventChainHash({
    seq,
    prevChainHash,
    eventId,
    vaultId: dossier.vaultId,
    network: dossier.network,
    ownerPubkey,
    kind: input.kind,
    scope,
    contentDigest,
    timestampUnix,
    verifierPubkey,
  });

  const record = Object.freeze({
    seq,
    eventId,
    vaultId: dossier.vaultId,
    network: dossier.network,
    ownerPubkey,
    kind: input.kind,
    scope,
    title,
    contentDigest,
    timestampUnix,
    prevChainHash,
    eventChainHash,
    verifierPubkey,
    verifierRole,
    verifierSignature,
    replacementValueAtomic,
  });

  dossier.events.push(record);
  if (scope === 'PersonalRecord') {
    dossier.personalRecords.push(record);
  } else {
    dossier.propertyAssets.push(record);
  }
  return record;
}

export function addDossierEvent(dossier, event) {
  return addDossierEventInternal(dossier, event, null);
}

export function addPersonalRecord(dossier, record) {
  return addDossierEventInternal(dossier, record, 'PersonalRecord');
}

export function addPropertyAsset(dossier, asset) {
  return addDossierEventInternal(dossier, asset, 'PropertyAsset');
}

export function computeDossierMerkleRootHex(dossier) {
  if (!dossier || dossier.type !== 'PropertyDossier') {
    throw new Error('valid PropertyDossier required');
  }
  if (dossier.events.length === 0) {
    throw new Error('cannot compute Merkle root for empty dossier');
  }
  const hashes = dossier.events.map((e) => e.eventChainHash);
  return bytesToHex(computeRfc9162MerkleRoot(hashes));
}

export function sealDossierDcanAnchor(dossier) {
  if (!dossier || dossier.type !== 'PropertyDossier') {
    throw new Error('valid PropertyDossier required');
  }
  if (dossier.events.length === 0) {
    throw new Error('cannot seal DCAN anchor for empty dossier');
  }
  const rootHex = computeDossierMerkleRootHex(dossier);
  return encodeDcanAnchor({
    epochSeq: BigInt(dossier.events.length),
    entryCount: dossier.events.length,
    merkleRoot: rootHex,
    profile: PROPERTY_DOSSIER_DCAN_PROFILE,
  });
}

// ============================================================================
// Pillar 2 — PropertyHealthReport, Selective Disclosure, Disaster Recovery & Transfer
// ============================================================================

/**
 * Exact insurer discount tier mapping (`property_mls.rs:902-910`):
 * `< 6000 -> 0 bps`, `6000..=7499 -> 500 bps (5%)`,
 * `7500..=8999 -> 1000 bps (10%)`, `>= 9000 -> 1500 bps (15%)`.
 */
export function insurerDiscountTierBps(scoreBps) {
  validateStrictIntRange('scoreBps', scoreBps, 0, 10000);
  if (scoreBps >= 9000) return 1500;
  if (scoreBps >= 7500) return 1000;
  if (scoreBps >= 6000) return 500;
  return 0;
}

export function insurerDiscountPercent(scoreBps) {
  return insurerDiscountTierBps(scoreBps) / 100;
}

/**
 * Deterministic `PropertyHealthReport` matching `property_mls.rs:775-928`:
 * - Baseline: `5000` bps
 * - Counts ONLY trusted-verifier-countersigned (`verifierPubkey` in `trustedVerifiers`,
 *   non-revoked, `verifierPubkey !== ownerPubkey`) `PropertyAsset` events, deduplicated by `eventId`.
 * - Ignores ALL `PersonalRecord` and self-attested events.
 * - Weights: DeedAndTitle (+1000), SurveyAndParcel (+750), PermitAndInspection (+1000),
 *   MaintenanceEvent (+750 each, max 2 = +1500), RenovationAndUpgrade (+500),
 *   DisasterInventorySnapshot (+750), InsuranceClaim (-1250 each). Clamped `[0, 10000]`.
 * - Fail-closed zeroing if `vaultStatus !== 'Active'` OR `legalHoldActive === true`.
 */
export function computePropertyHealthReport(
  dossier,
  {
    vaultStatus = dossier?.vaultStatus ?? 'Active',
    legalHoldActive = dossier?.legalHoldActive ?? false,
    activeLegalHolds = 0,
    trustedVerifiers = [],
    revokedPubkeys = [],
  } = {},
) {
  if (!dossier || dossier.type !== 'PropertyDossier') {
    throw new Error('valid PropertyDossier required');
  }
  validateVaultStatus(vaultStatus);
  if (typeof legalHoldActive !== 'boolean') {
    throw new Error('legalHoldActive must be a boolean');
  }
  validateStrictIntRange('activeLegalHolds', activeLegalHolds, 0, 64);

  if (!Array.isArray(trustedVerifiers)) {
    throw new Error('trustedVerifiers must be an array');
  }
  if (!Array.isArray(revokedPubkeys)) {
    throw new Error('revokedPubkeys must be an array');
  }

  const trustedSet = new Set(trustedVerifiers.map((pk) => normalizeCompressedPubkey(pk, 'trustedVerifier')));
  const revokedSet = new Set(revokedPubkeys.map((pk) => normalizeCompressedPubkey(pk, 'revokedPubkey')));

  let verifiedPropertyEventCount = 0;
  let selfAttestedPropertyEventCount = 0;
  let verifiedClaimsCount = 0;
  let verifiedMaintenanceCount = 0;
  let hasVerifiedDeed = false;
  let hasVerifiedSurvey = false;
  let hasVerifiedInspection = false;
  let hasVerifiedRenovation = false;
  let hasDisasterInventory = false;

  const seenEventIds = new Set();
  const allEvents = [...(dossier.priorPropertyEvents || []), ...(dossier.events || [])];

  for (const ev of allEvents) {
    if (!ev || typeof ev !== 'object' || typeof ev.eventId !== 'string') {
      throw new Error('malformed event in dossier');
    }
    if (seenEventIds.has(ev.eventId)) {
      throw new Error(`duplicate eventId '${ev.eventId}' across dossier history`);
    }
    seenEventIds.add(ev.eventId);

    const scope = getDossierScope(ev.kind);
    if (scope !== 'PropertyAsset') {
      continue;
    }

    if (!ev.verifierPubkey || !ev.verifierSignature) {
      selfAttestedPropertyEventCount += 1;
      continue;
    }

    const vpk = normalizeCompressedPubkey(ev.verifierPubkey, 'ev.verifierPubkey');
    const opk = normalizeCompressedPubkey(ev.ownerPubkey, 'ev.ownerPubkey');
    if (vpk === opk) {
      // Self-countersignature never counts as trusted third-party attestation
      selfAttestedPropertyEventCount += 1;
      continue;
    }

    if (trustedSet.has(vpk) && !revokedSet.has(vpk)) {
      verifiedPropertyEventCount += 1;
      switch (ev.kind) {
        case 'DeedAndTitle':
          hasVerifiedDeed = true;
          break;
        case 'SurveyAndParcel':
          hasVerifiedSurvey = true;
          break;
        case 'PermitAndInspection':
          hasVerifiedInspection = true;
          break;
        case 'MaintenanceEvent':
          verifiedMaintenanceCount += 1;
          break;
        case 'RenovationAndUpgrade':
          hasVerifiedRenovation = true;
          break;
        case 'DisasterInventorySnapshot':
          hasDisasterInventory = true;
          break;
        case 'InsuranceClaim':
          verifiedClaimsCount += 1;
          break;
        case 'ApplianceAndSystemInstall':
        case 'HomeInsurancePolicy':
          break;
        default:
          break;
      }
    }
  }

  let rawScore = PROPERTY_HEALTH_BASE_BPS;
  if (hasVerifiedDeed) rawScore += 1000;
  if (hasVerifiedSurvey) rawScore += 750;
  if (hasVerifiedInspection) rawScore += 1000;
  rawScore += Math.min(verifiedMaintenanceCount, 2) * 750;
  if (hasVerifiedRenovation) rawScore += 500;
  if (hasDisasterInventory) rawScore += 750;
  rawScore -= verifiedClaimsCount * 1250;
  const clampedRaw = Math.max(0, Math.min(10000, rawScore));

  const effectiveLegalHold = legalHoldActive || activeLegalHolds > 0;
  const frozen = vaultStatus !== 'Active' || effectiveLegalHold;
  const healthScoreBps = frozen ? 0 : clampedRaw;
  const discountBps = frozen ? 0 : insurerDiscountTierBps(healthScoreBps);

  return {
    type: 'PropertyHealthReport',
    dossierId: dossier.id,
    propertyVaultId: dossier.vaultId,
    vaultStatus,
    legalHoldActive: effectiveLegalHold,
    activeLegalHolds: effectiveLegalHold ? Math.max(1, activeLegalHolds) : 0,
    verifiedPropertyEventCount,
    selfAttestedPropertyEventCount,
    verifiedClaimsCount,
    verifiedMaintenanceCount,
    hasVerifiedDeed,
    hasVerifiedSurvey,
    hasVerifiedInspection,
    hasVerifiedRenovation,
    hasDisasterInventory,
    rawScoreBps: clampedRaw,
    healthScoreBps,
    scoreBps: healthScoreBps,
    insuranceDiscountTierBps: discountBps,
    insurerDiscountPercent: discountBps / 100,
  };
}

export const createPropertyHealthReport = computePropertyHealthReport;

/**
 * Audience-scoped, time-bounded `UnderwritingDisclosurePacket` with RFC 9162 inclusion proofs.
 * Hard privacy firewall: rejects PersonalRecord AND unverified/self-attested events.
 */
export function exportUnderwritingDisclosurePacket(
  dossier,
  report,
  {
    audiencePubkey,
    issuedAtUnix,
    expiresAtUnix,
    leafIndices = null,
    includePersonal = false,
  } = {},
) {
  if (!dossier || dossier.type !== 'PropertyDossier') {
    throw new Error('valid PropertyDossier required');
  }
  if (!report || report.type !== 'PropertyHealthReport') {
    throw new Error('valid PropertyHealthReport required');
  }
  if (report.dossierId !== dossier.id) {
    throw new Error('PropertyHealthReport dossierId does not match dossier.id');
  }
  if (includePersonal) {
    throw new Error('PersonalRecord leak blocked: underwriting packet is PropertyAsset only');
  }

  const audience = normalizeCompressedPubkey(audiencePubkey, 'audiencePubkey');
  if (audience === dossier.ownerPubkey) {
    throw new Error('audiencePubkey must differ from dossier.ownerPubkey');
  }
  validatePositiveUnix('issuedAtUnix', issuedAtUnix);
  validatePositiveUnix('expiresAtUnix', expiresAtUnix);
  if (expiresAtUnix <= issuedAtUnix) {
    throw new Error('expiresAtUnix must exceed issuedAtUnix');
  }
  if (expiresAtUnix - issuedAtUnix > MAX_UNDERWRITING_PACKET_TTL_SECS) {
    throw new Error(`underwriting packet TTL exceeds MAX_UNDERWRITING_PACKET_TTL_SECS (${MAX_UNDERWRITING_PACKET_TTL_SECS})`);
  }

  if (dossier.events.length === 0) {
    throw new Error('cannot export underwriting packet from empty dossier');
  }

  const chainHashes = dossier.events.map((e) => e.eventChainHash);
  const anchoredMerkleRootHex = bytesToHex(computeRfc9162MerkleRoot(chainHashes));

  let selectedIndices;
  if (leafIndices !== null) {
    if (!Array.isArray(leafIndices) || leafIndices.length === 0 || leafIndices.length > MAX_DOSSIER_DISCLOSED_EVENTS) {
      throw new Error(`leafIndices must contain 1..=${MAX_DOSSIER_DISCLOSED_EVENTS} entries`);
    }
    const seen = new Set();
    selectedIndices = [];
    for (const idx of leafIndices) {
      validateStrictIntRange('leafIndex', idx, 0, dossier.events.length - 1);
      if (seen.has(idx)) {
        throw new Error(`duplicate leafIndex ${idx}`);
      }
      seen.add(idx);
      selectedIndices.push(idx);
    }
  } else {
    selectedIndices = [];
    for (let i = 0; i < dossier.events.length; i += 1) {
      const ev = dossier.events[i];
      if (
        getDossierScope(ev.kind) === 'PropertyAsset' &&
        ev.verifierPubkey &&
        ev.verifierSignature &&
        ev.verifierPubkey !== ev.ownerPubkey
      ) {
        selectedIndices.push(i);
      }
    }
    if (selectedIndices.length === 0) {
      throw new Error('underwriting disclosure requires at least one verifier-countersigned PropertyAsset event');
    }
    if (selectedIndices.length > MAX_DOSSIER_DISCLOSED_EVENTS) {
      selectedIndices = selectedIndices.slice(0, MAX_DOSSIER_DISCLOSED_EVENTS);
    }
  }

  const disclosedEvents = [];
  for (const idx of selectedIndices) {
    const ev = dossier.events[idx];
    if (getDossierScope(ev.kind) !== 'PropertyAsset') {
      throw new Error('privacy firewall: PersonalRecord events cannot be disclosed in UnderwritingDisclosurePacket');
    }
    if (!ev.verifierPubkey || !ev.verifierSignature || ev.verifierPubkey === ev.ownerPubkey) {
      throw new Error('underwriting disclosure requires verifier-countersigned PropertyAsset events');
    }
    const merkleProof = computeRfc9162InclusionPath(chainHashes, idx);
    disclosedEvents.push({
      leafIndex: idx,
      event: { ...ev },
      eventChainHash: ev.eventChainHash,
      merkleProof,
    });
  }

  const packet = {
    type: 'UnderwritingDisclosurePacket',
    version: PROPERTY_DOSSIER_VERSION,
    dossierId: dossier.id,
    propertyVaultId: dossier.vaultId,
    network: dossier.network,
    ownerPubkey: dossier.ownerPubkey,
    audiencePubkey: audience,
    issuedAtUnix,
    expiresAtUnix,
    anchoredMerkleRootHex,
    anchoredEventCount: dossier.events.length,
    disclosedEvents,
    healthReport: {
      dossierId: report.dossierId,
      vaultStatus: report.vaultStatus,
      legalHoldActive: report.legalHoldActive,
      healthScoreBps: report.healthScoreBps,
      insuranceDiscountTierBps: report.insuranceDiscountTierBps,
      insurerDiscountPercent: report.insurerDiscountPercent,
      verifiedPropertyEventCount: report.verifiedPropertyEventCount,
      verifiedClaimsCount: report.verifiedClaimsCount,
    },
  };

  assertNoPersonalRecords(packet);
  return packet;
}

/**
 * Offline verification of an `UnderwritingDisclosurePacket` against a 65-byte L1 `DCAN` anchor.
 */
export function verifyUnderwritingDisclosurePacket(packet, dcanAnchorBytes, expectedAudiencePubkey, nowUnix) {
  if (!packet || packet.type !== 'UnderwritingDisclosurePacket') {
    throw new Error('valid UnderwritingDisclosurePacket required');
  }
  assertNoPersonalRecords(packet);
  const audience = normalizeCompressedPubkey(expectedAudiencePubkey, 'expectedAudiencePubkey');
  if (packet.audiencePubkey !== audience) {
    throw new Error('underwriting packet audiencePubkey mismatch');
  }
  validatePositiveUnix('nowUnix', nowUnix);
  if (nowUnix > packet.expiresAtUnix) {
    throw new Error('underwriting packet has expired');
  }
  const anchor = decodeDcanAnchor(dcanAnchorBytes, PROPERTY_DOSSIER_DCAN_PROFILE);
  if (
    anchor.merkleRootHex !== packet.anchoredMerkleRootHex ||
    anchor.entryCount !== packet.anchoredEventCount
  ) {
    throw new Error('underwriting packet anchor does not match Bitcoin L1 DCAN anchor');
  }
  for (const item of packet.disclosedEvents) {
    if (getDossierScope(item.event.kind) !== 'PropertyAsset') {
      throw new Error('PersonalRecord rejected during underwriting verification');
    }
    if (!item.event.verifierPubkey || !item.event.verifierSignature) {
      throw new Error('unverified event rejected during underwriting verification');
    }
    const ok = verifyRfc9162InclusionPath(
      item.leafIndex,
      anchor.entryCount,
      item.eventChainHash,
      item.merkleProof,
      anchor.merkleRootHex,
    );
    if (!ok) {
      throw new Error(`RFC 9162 Merkle inclusion proof failed for leafIndex ${item.leafIndex}`);
    }
  }
  return { valid: true, verifiedLeaves: packet.disclosedEvents.length, merkleRootHex: anchor.merkleRootHex };
}

export function createContentsManifest(dossier) {
  if (!dossier || dossier.type !== 'PropertyDossier') {
    throw new Error('valid PropertyDossier required');
  }
  const allEvents = [...dossier.priorPropertyEvents, ...dossier.events];
  const verifiedItems = allEvents.filter(
    (ev) =>
      ev.kind === 'DisasterInventorySnapshot' &&
      ev.verifierPubkey &&
      ev.verifierSignature &&
      ev.verifierPubkey !== ev.ownerPubkey,
  );
  let totalReplacementValueAtomic = 0n;
  for (const item of verifiedItems) {
    const val = typeof item.replacementValueAtomic === 'bigint' ? item.replacementValueAtomic : 0n;
    totalReplacementValueAtomic += val;
    if (totalReplacementValueAtomic > PROPERTY_MLS_MAX_OMNI_ATOMIC) {
      throw new Error('verifiedContentsReplacementValueAtomic exceeds PROPERTY_MLS_MAX_OMNI_ATOMIC');
    }
  }
  const manifest = {
    type: 'DisasterRecoveryManifest',
    dossierId: dossier.id,
    propertyVaultId: dossier.vaultId,
    items: verifiedItems.map((ev) => ({ ...ev })),
    verifiedCount: verifiedItems.length,
    verifiedContentsReplacementValueAtomic: totalReplacementValueAtomic,
    preLossVerified: verifiedItems.length > 0,
  };
  assertNoPersonalRecords(manifest);
  return manifest;
}

/**
 * Guardian recovery configuration enforcing unique compressed pubkeys, no owner self-guardian,
 * `1 <= threshold <= guardians.length <= MAX_RECOVERY_RECIPIENTS (16)`.
 */
export function createGuardianRecovery({ ownerPubkey, guardians, threshold } = {}) {
  const owner = normalizeCompressedPubkey(ownerPubkey, 'ownerPubkey');
  if (!Array.isArray(guardians) || guardians.length === 0) {
    throw new Error('guardians must be a non-empty array');
  }
  if (guardians.length > MAX_RECOVERY_RECIPIENTS) {
    throw new Error(`guardians count exceeds MAX_RECOVERY_RECIPIENTS (${MAX_RECOVERY_RECIPIENTS})`);
  }

  const seen = new Set();
  const normalizedGuardians = [];
  for (const g of guardians) {
    const pk = normalizeCompressedPubkey(g, 'guardianPubkey');
    if (pk === owner) {
      throw new Error('owner cannot be registered as a recovery guardian');
    }
    if (seen.has(pk)) {
      throw new Error(`duplicate guardian pubkey '${pk}'`);
    }
    seen.add(pk);
    normalizedGuardians.push(pk);
  }

  validateStrictIntRange('threshold', threshold, 1, normalizedGuardians.length);
  return Object.freeze({
    type: 'GuardianRecoveryPlan',
    ownerPubkey: owner,
    guardians: Object.freeze(normalizedGuardians),
    threshold,
  });
}

export function recoverWithGuardians(plan, approvals) {
  if (!plan || plan.type !== 'GuardianRecoveryPlan' || !Array.isArray(plan.guardians)) {
    throw new Error('valid GuardianRecoveryPlan required');
  }
  if (!Array.isArray(approvals)) {
    throw new Error('approvals must be an array');
  }

  const allowed = new Set(plan.guardians);
  const uniqueValid = new Set();
  for (const a of approvals) {
    if (!isValidCompressedPubkey(a)) {
      continue;
    }
    const pk = a.toLowerCase();
    if (pk === plan.ownerPubkey) {
      continue;
    }
    if (allowed.has(pk)) {
      uniqueValid.add(pk);
    }
  }

  if (uniqueValid.size < plan.threshold) {
    throw new Error(`guardian threshold not met (${uniqueValid.size}/${plan.threshold})`);
  }

  return {
    recovered: true,
    approvals: uniqueValid.size,
    threshold: plan.threshold,
    approvedBy: [...uniqueValid],
  };
}

/**
 * Privacy-firewalled property dossier transfer on home sale:
 * - Rejects if `legalHoldActive === true` or `vaultStatus !== 'Active'`
 * - Rejects self-transfer (`toOwnerPubkey === dossier.ownerPubkey` or `toVaultId === dossier.vaultId`)
 * - Strips 100% of `PersonalRecord` AND 100% of self-attested events
 * - Preserves ONLY verifier-countersigned `PropertyAsset` events with `lineageParentRoot`.
 */
export function transferPropertyDossier(
  dossier,
  {
    toOwnerPubkey,
    toVaultId,
    vaultStatus = dossier?.vaultStatus ?? 'Active',
    legalHoldActive = dossier?.legalHoldActive ?? false,
  } = {},
) {
  if (!dossier || dossier.type !== 'PropertyDossier') {
    throw new Error('valid PropertyDossier required');
  }
  validateVaultStatus(vaultStatus);
  if (typeof legalHoldActive !== 'boolean') {
    throw new Error('legalHoldActive must be a boolean');
  }
  if (vaultStatus !== 'Active') {
    throw new Error(`property vault must be Active for dossier transfer, got '${vaultStatus}'`);
  }
  if (legalHoldActive || dossier.legalHoldActive) {
    throw new Error('active legal hold blocks property dossier transfer');
  }

  const newOwner = normalizeCompressedPubkey(toOwnerPubkey, 'toOwnerPubkey');
  if (newOwner === dossier.ownerPubkey) {
    throw new Error('self-transfer rejected: toOwnerPubkey must differ from dossier.ownerPubkey');
  }
  validateCleanString('toVaultId', toVaultId, MAX_VAULT_ID_BYTES);
  if (toVaultId === dossier.vaultId) {
    throw new Error('self-transfer rejected: toVaultId must differ from dossier.vaultId');
  }

  const lineageParentRoot = dossier.events.length > 0
    ? computeDossierMerkleRootHex(dossier)
    : dossier.lineageParentRoot;

  const transferredPropertyEvents = [];
  let strippedPersonalCount = 0;
  let strippedSelfAttestedCount = 0;
  const seenIds = new Set();

  for (const ev of [...dossier.priorPropertyEvents, ...dossier.events]) {
    if (seenIds.has(ev.eventId)) {
      throw new Error(`duplicate eventId '${ev.eventId}' in transfer`);
    }
    seenIds.add(ev.eventId);

    if (getDossierScope(ev.kind) !== 'PropertyAsset') {
      strippedPersonalCount += 1;
      continue;
    }
    if (!ev.verifierPubkey || !ev.verifierSignature || ev.verifierPubkey === ev.ownerPubkey) {
      strippedSelfAttestedCount += 1;
      continue;
    }
    transferredPropertyEvents.push({ ...ev });
  }

  const buyerDossier = {
    type: 'PropertyDossier',
    version: PROPERTY_DOSSIER_VERSION,
    id: `${dossier.id}-transferred`,
    fromDossierId: dossier.id,
    vaultId: toVaultId,
    toVaultId,
    propertyId: dossier.propertyId,
    network: dossier.network,
    ownerPubkey: newOwner,
    vaultStatus: 'Active',
    legalHoldActive: false,
    lineageParentRoot,
    priorPropertyEvents: transferredPropertyEvents,
    events: [],
    propertyAssets: transferredPropertyEvents.map((e) => ({ ...e })),
    personalRecords: [],
    transferredAssetCount: transferredPropertyEvents.length,
    strippedPersonalCount,
    strippedSelfAttestedCount,
  };

  assertNoPersonalRecords(buyerDossier);
  return buyerDossier;
}

export const transfer_property_dossier = transferPropertyDossier;

// ============================================================================
// Pillar 3 — Post-NAR Decentralized Open MLS
// ============================================================================

/**
 * Post-NAR dual-signed Buyer-Broker commission cap agreement (`property_mls.rs:1770-1850`).
 * Strictly validates integer `maxCommissionBps` in `0..=500`, distinct compressed pubkeys
 * (`buyerPubkey !== buyerBrokerPubkey`, and `!== sellerPubkey` when provided), distinct
 * non-empty signatures, and valid TTL `<= 365 days`.
 */
export function createSignedBrokerAgreement({
  agreementId = null,
  network = 'mainnet',
  buyerPubkey,
  buyerBrokerPubkey,
  sellerPubkey = null,
  maxCommissionBps,
  validFromUnix,
  expiresAtUnix,
  buyerSignature,
  brokerSignature,
} = {}) {
  validateNetwork(network);
  const buyer = normalizeCompressedPubkey(buyerPubkey, 'buyerPubkey');
  const broker = normalizeCompressedPubkey(buyerBrokerPubkey, 'buyerBrokerPubkey');
  if (buyer === broker) {
    throw new Error('buyerPubkey and buyerBrokerPubkey must be strictly distinct');
  }
  if (sellerPubkey !== null && sellerPubkey !== undefined) {
    const seller = normalizeCompressedPubkey(sellerPubkey, 'sellerPubkey');
    if (broker === seller) {
      throw new Error('buyerBrokerPubkey must differ from sellerPubkey');
    }
    if (buyer === seller) {
      throw new Error('buyerPubkey must differ from sellerPubkey');
    }
  }

  validateStrictIntRange('maxCommissionBps', maxCommissionBps, 0, MAX_BROKER_FEE_BPS);
  validatePositiveUnix('validFromUnix', validFromUnix);
  validatePositiveUnix('expiresAtUnix', expiresAtUnix);
  if (expiresAtUnix <= validFromUnix) {
    throw new Error('expiresAtUnix must exceed validFromUnix');
  }
  if (expiresAtUnix - validFromUnix > MAX_MLS_LISTING_TTL_SECS) {
    throw new Error(`broker agreement TTL exceeds MAX_MLS_LISTING_TTL_SECS (${MAX_MLS_LISTING_TTL_SECS})`);
  }

  const bSig = validateCleanString('buyerSignature', buyerSignature, 512);
  const brSig = validateCleanString('brokerSignature', brokerSignature, 512);
  if (bSig === brSig) {
    throw new Error('buyerSignature and brokerSignature must be distinct');
  }

  const resolvedId = agreementId !== null
    ? normalizeNonZeroHash32Hex(agreementId, 'agreementId')
    : sha256Hex(`Mastercoin/MlsBrokerAgreement/v1\0|${network}|${buyer}|${broker}|${maxCommissionBps}|${validFromUnix}|${expiresAtUnix}`);

  return Object.freeze({
    type: 'SignedBrokerAgreement',
    version: PROPERTY_DOSSIER_VERSION,
    agreementId: resolvedId,
    network,
    buyerPubkey: buyer,
    buyerBrokerPubkey: broker,
    maxCommissionBps,
    validFromUnix,
    expiresAtUnix,
    buyerSignature: bSig,
    brokerSignature: brSig,
    dualSigned: true,
  });
}

export function createMlsListing(
  vault,
  dossier,
  {
    listingId = null,
    parcelId,
    geohash,
    askingPriceAtomic,
    listingBrokerPubkey = null,
    listingBrokerBps = 0,
    issuedAtUnix,
    expiresAtUnix,
  } = {},
) {
  if (!vault || vault.type !== 'PropertyVault') {
    throw new Error('MLS listing must be bound to a PropertyVault');
  }
  if (vault.status !== 'Active') {
    throw new Error(`PropertyVault must be Active to list, got '${vault.status}'`);
  }
  if (vault.legalHoldActive) {
    throw new Error('active legal hold blocks MLS listing creation');
  }
  if (!dossier || dossier.type !== 'PropertyDossier' || dossier.vaultId !== vault.vaultId) {
    throw new Error('MLS listing requires a matching PropertyDossier');
  }

  validateCleanString('parcelId', parcelId, MAX_PARCEL_ID_BYTES);
  validateGeohash(geohash);
  validateAtomicBigInt('askingPriceAtomic', askingPriceAtomic, 1n, PROPERTY_MLS_MAX_OMNI_ATOMIC);
  validateStrictIntRange('listingBrokerBps', listingBrokerBps, 0, MAX_BROKER_FEE_BPS);

  let normalizedListingBroker = null;
  if (listingBrokerPubkey !== null && listingBrokerPubkey !== undefined && listingBrokerPubkey !== '') {
    normalizedListingBroker = normalizeCompressedPubkey(listingBrokerPubkey, 'listingBrokerPubkey');
    if (normalizedListingBroker === vault.ownerPubkey) {
      throw new Error('listingBrokerPubkey must differ from seller ownerPubkey');
    }
  } else if (listingBrokerBps !== 0) {
    throw new Error('listingBrokerBps > 0 requires a valid listingBrokerPubkey');
  }

  validatePositiveUnix('issuedAtUnix', issuedAtUnix);
  validatePositiveUnix('expiresAtUnix', expiresAtUnix);
  if (expiresAtUnix <= issuedAtUnix) {
    throw new Error('listing expiresAtUnix must exceed issuedAtUnix');
  }
  if (expiresAtUnix - issuedAtUnix > MAX_MLS_LISTING_TTL_SECS) {
    throw new Error(`listing TTL exceeds MAX_MLS_LISTING_TTL_SECS (${MAX_MLS_LISTING_TTL_SECS})`);
  }

  const dossierAnchorBytes = sealDossierDcanAnchor(dossier);
  const dossierAnchor = decodeDcanAnchor(dossierAnchorBytes, PROPERTY_DOSSIER_DCAN_PROFILE);
  const resolvedListingId = listingId !== null
    ? normalizeNonZeroHash32Hex(listingId, 'listingId')
    : sha256Hex(`Mastercoin/MlsListing/v1\0|${vault.vaultId}|${parcelId}|${geohash}|${askingPriceAtomic}|${issuedAtUnix}`);

  const listing = {
    type: 'SignedMlsListing',
    version: PROPERTY_DOSSIER_VERSION,
    listingId: resolvedListingId,
    vaultId: vault.vaultId,
    network: vault.network,
    sellerPubkey: vault.ownerPubkey,
    parcelId,
    geohash,
    askingPriceAtomic,
    listingBrokerPubkey: normalizedListingBroker,
    listingBrokerBps,
    mlsPlatformCutBps: MLS_CUT_BPS,
    dossierMerkleRootHex: dossierAnchor.merkleRootHex,
    dossierEventCount: dossierAnchor.entryCount,
    dossierDcanAnchorHex: bytesToHex(dossierAnchorBytes),
    status: 'Active',
    revision: 1,
    issuedAtUnix,
    expiresAtUnix,
  };
  vault.listings.push(listing);
  return listing;
}

export function sealMlsRegistryDcanAnchor(listings, epochSeq = null) {
  if (!Array.isArray(listings) || listings.length === 0 || listings.length > MAX_MLS_LISTINGS) {
    throw new Error(`MLS registry anchor requires 1..=${MAX_MLS_LISTINGS} listings`);
  }
  const commitments = listings.map((l) =>
    sha256Hex(
      concatBytes(
        utf8Bytes(MLS_REGISTRY_LEAF_DOMAIN),
        hexToBytes(normalizeNonZeroHash32Hex(l.listingId, 'listingId'), 32),
        encodeLpStr(l.vaultId),
        encodeLpStr(l.status),
        encodeU64BE(l.revision ?? 1),
      ),
    ),
  );
  const rootHex = bytesToHex(computeRfc9162MerkleRoot(commitments));
  return encodeDcanAnchor({
    epochSeq: epochSeq ?? BigInt(listings.length),
    entryCount: listings.length,
    merkleRoot: rootHex,
    profile: MLS_DCAN_PROFILE,
  });
}

export function createSignedShowingPass({
  passId = null,
  listingId,
  vaultId,
  network = 'mainnet',
  issuerPubkey,
  visitorPubkey,
  validFromUnix,
  expiresAtUnix,
  issuerSignature,
  revokedPubkeys = [],
} = {}) {
  const normListingId = normalizeNonZeroHash32Hex(listingId, 'listingId');
  validateCleanString('vaultId', vaultId, MAX_VAULT_ID_BYTES);
  validateNetwork(network);
  const issuer = normalizeCompressedPubkey(issuerPubkey, 'issuerPubkey');
  const visitor = normalizeCompressedPubkey(visitorPubkey, 'visitorPubkey');
  if (issuer === visitor) {
    throw new Error('visitorPubkey must differ from issuerPubkey');
  }

  const revokedSet = new Set(revokedPubkeys.map((pk) => normalizeCompressedPubkey(pk, 'revokedPubkey')));
  if (revokedSet.has(issuer)) {
    throw new Error('issuerPubkey is revoked in Web of Trust');
  }
  if (revokedSet.has(visitor)) {
    throw new Error('visitorPubkey is revoked in Web of Trust');
  }

  validatePositiveUnix('validFromUnix', validFromUnix);
  validatePositiveUnix('expiresAtUnix', expiresAtUnix);
  if (expiresAtUnix <= validFromUnix) {
    throw new Error('showing pass expiresAtUnix must exceed validFromUnix');
  }
  if (expiresAtUnix - validFromUnix > MAX_SHOWING_PASS_TTL_SECS) {
    throw new Error(`showing pass TTL exceeds MAX_SHOWING_PASS_TTL_SECS (${MAX_SHOWING_PASS_TTL_SECS})`);
  }
  const sig = validateCleanString('issuerSignature', issuerSignature, 512);

  const resolvedPassId = passId !== null
    ? normalizeNonZeroHash32Hex(passId, 'passId')
    : sha256Hex(`Mastercoin/MlsShowingPass/v1\0|${normListingId}|${issuer}|${visitor}|${validFromUnix}|${expiresAtUnix}`);

  return Object.freeze({
    type: 'SignedShowingPass',
    version: PROPERTY_DOSSIER_VERSION,
    passId: resolvedPassId,
    listingId: normListingId,
    vaultId,
    network,
    issuerPubkey: issuer,
    visitorPubkey: visitor,
    validFromUnix,
    expiresAtUnix,
    issuerSignature: sig,
  });
}

// ============================================================================
// Pillar 4 — Exact BigInt Closing Split & Strict 4-Contingency Closing Gate
// ============================================================================

/**
 * Exact `BigInt` closing payout calculator matching `MlsClosingEngine::compute_payouts`
 * (`property_mls.rs:2394-2479`):
 * - Pure `BigInt` atomic amounts (`1n..=9223372036854775807n`), zero JS float rounding.
 * - Strict integer BPS checks: listingBrokerBps `0..=500`, buyerBrokerBps `0..=500`, titleFeeBps `0..=300`.
 * - Enforces `totalFees < offerPriceAtomic` (`sellerNetAtomic >= 1n`),
 *   `mlsPlatformCutAtomic === 0n`, and exact conservation sum `=== offerPriceAtomic`.
 */
export function computeClosingSplit({
  offerPriceAtomic,
  earnestMoneyAtomic,
  listingBrokerPubkey = null,
  listingBrokerBps = 0,
  buyerBrokerPubkey = null,
  buyerBrokerBps = 0,
  brokerAgreement = null,
  titleFeeBps = 0,
} = {}) {
  validateAtomicBigInt('offerPriceAtomic', offerPriceAtomic, 1n, PROPERTY_MLS_MAX_OMNI_ATOMIC);
  validateAtomicBigInt('earnestMoneyAtomic', earnestMoneyAtomic, 1n, offerPriceAtomic);

  validateStrictIntRange('listingBrokerBps', listingBrokerBps, 0, MAX_BROKER_FEE_BPS);
  validateStrictIntRange('buyerBrokerBps', buyerBrokerBps, 0, MAX_BROKER_FEE_BPS);
  validateStrictIntRange('titleFeeBps', titleFeeBps, 0, MAX_TITLE_FEE_BPS);

  let normListingBroker = null;
  if (listingBrokerPubkey !== null && listingBrokerPubkey !== undefined && listingBrokerPubkey !== '') {
    normListingBroker = normalizeCompressedPubkey(listingBrokerPubkey, 'listingBrokerPubkey');
  } else if (listingBrokerBps > 0) {
    throw new Error('listingBrokerBps > 0 requires a valid listingBrokerPubkey');
  }

  let normBuyerBroker = null;
  if (buyerBrokerPubkey !== null && buyerBrokerPubkey !== undefined && buyerBrokerPubkey !== '') {
    normBuyerBroker = normalizeCompressedPubkey(buyerBrokerPubkey, 'buyerBrokerPubkey');
  } else if (buyerBrokerBps > 0) {
    throw new Error('buyerBrokerBps > 0 requires a valid buyerBrokerPubkey');
  }

  if (brokerAgreement !== null && brokerAgreement !== undefined) {
    if (brokerAgreement.type !== 'SignedBrokerAgreement') {
      throw new Error('invalid brokerAgreement object');
    }
    validateStrictIntRange('brokerAgreement.maxCommissionBps', brokerAgreement.maxCommissionBps, 0, MAX_BROKER_FEE_BPS);
    if (buyerBrokerBps > brokerAgreement.maxCommissionBps) {
      throw new Error(`buyerBrokerBps (${buyerBrokerBps}) exceeds brokerAgreement.maxCommissionBps (${brokerAgreement.maxCommissionBps})`);
    }
    if (normBuyerBroker !== null && normBuyerBroker !== brokerAgreement.buyerBrokerPubkey) {
      throw new Error('buyerBrokerPubkey does not match brokerAgreement.buyerBrokerPubkey');
    }
  } else if (buyerBrokerBps > 0) {
    throw new Error('buyerBrokerBps > 0 requires a dual-signed SignedBrokerAgreement (Post-NAR rule)');
  }

  const listingBrokerFeeAtomic = normListingBroker !== null
    ? (offerPriceAtomic * BigInt(listingBrokerBps)) / 10000n
    : 0n;
  const buyerBrokerFeeAtomic = normBuyerBroker !== null
    ? (offerPriceAtomic * BigInt(buyerBrokerBps)) / 10000n
    : 0n;
  const titleFeeAtomic = (offerPriceAtomic * BigInt(titleFeeBps)) / 10000n;
  const mlsPlatformCutAtomic = 0n;

  const totalFeesAtomic = listingBrokerFeeAtomic + buyerBrokerFeeAtomic + titleFeeAtomic;
  if (totalFeesAtomic >= offerPriceAtomic) {
    throw new Error('total closing fees must be strictly less than offerPriceAtomic (sellerNetAtomic must be >= 1)');
  }

  const sellerNetAtomic = offerPriceAtomic - totalFeesAtomic;
  const remainingCashToCloseAtomic = offerPriceAtomic - earnestMoneyAtomic;

  const conserved =
    listingBrokerFeeAtomic +
    buyerBrokerFeeAtomic +
    titleFeeAtomic +
    sellerNetAtomic +
    mlsPlatformCutAtomic;
  if (conserved !== offerPriceAtomic || sellerNetAtomic < 1n || mlsPlatformCutAtomic !== 0n) {
    throw new Error('closing split conservation invariant failed');
  }

  return Object.freeze({
    offerPriceAtomic,
    earnestMoneyAtomic,
    remainingCashToCloseAtomic,
    listingBrokerBps,
    buyerBrokerBps,
    titleFeeBps,
    listingBrokerFeeAtomic,
    buyerBrokerFeeAtomic,
    titleFeeAtomic,
    totalFeesAtomic,
    sellerNetAtomic,
    mlsPlatformCutBps: MLS_CUT_BPS,
    mlsPlatformCutAtomic,
  });
}

export function createEscrowContract({
  contractId = null,
  listing,
  buyerPubkey,
  escrowArbiterPubkey,
  offerPriceAtomic,
  earnestMoneyAtomic,
  buyerBrokerAgreement = null,
  buyerBrokerPubkey = null,
  buyerBrokerBps = 0,
  titleFeeBps = 0,
  acceptedAtUnix,
  inspectionDeadlineUnix,
  appraisalDeadlineUnix,
  financingDeadlineUnix,
  closingDeadlineUnix,
} = {}) {
  if (!listing || listing.type !== 'SignedMlsListing') {
    throw new Error('valid SignedMlsListing required');
  }
  const buyer = normalizeCompressedPubkey(buyerPubkey, 'buyerPubkey');
  const arbiter = normalizeCompressedPubkey(escrowArbiterPubkey, 'escrowArbiterPubkey');
  if (buyer === listing.sellerPubkey) {
    throw new Error('buyerPubkey must differ from sellerPubkey');
  }
  if (arbiter === listing.sellerPubkey || arbiter === buyer) {
    throw new Error('escrowArbiterPubkey must differ from sellerPubkey and buyerPubkey');
  }
  if (listing.listingBrokerPubkey && (listing.listingBrokerPubkey === buyer || listing.listingBrokerPubkey === arbiter)) {
    throw new Error('listingBrokerPubkey must differ from buyerPubkey and escrowArbiterPubkey');
  }
  if (buyerBrokerAgreement) {
    if (buyerBrokerAgreement.type !== 'SignedBrokerAgreement') {
      throw new Error('invalid buyerBrokerAgreement');
    }
    if (buyerBrokerAgreement.buyerPubkey !== buyer) {
      throw new Error('buyerBrokerAgreement.buyerPubkey does not match buyerPubkey');
    }
    if (buyerBrokerAgreement.buyerBrokerPubkey === listing.sellerPubkey) {
      throw new Error('buyerBrokerPubkey cannot be sellerPubkey');
    }
  }

  validatePositiveUnix('acceptedAtUnix', acceptedAtUnix);
  validatePositiveUnix('inspectionDeadlineUnix', inspectionDeadlineUnix);
  validatePositiveUnix('appraisalDeadlineUnix', appraisalDeadlineUnix);
  validatePositiveUnix('financingDeadlineUnix', financingDeadlineUnix);
  validatePositiveUnix('closingDeadlineUnix', closingDeadlineUnix);
  if (
    inspectionDeadlineUnix < acceptedAtUnix ||
    appraisalDeadlineUnix < inspectionDeadlineUnix ||
    financingDeadlineUnix < appraisalDeadlineUnix ||
    closingDeadlineUnix < financingDeadlineUnix
  ) {
    throw new Error('contract deadlines must be monotonic and >= acceptedAtUnix');
  }

  const resolvedBuyerBroker = buyerBrokerPubkey ?? buyerBrokerAgreement?.buyerBrokerPubkey ?? null;
  // Validate split upfront so invalid contracts fail closed immediately
  const payouts = computeClosingSplit({
    offerPriceAtomic,
    earnestMoneyAtomic,
    listingBrokerPubkey: listing.listingBrokerPubkey,
    listingBrokerBps: listing.listingBrokerBps,
    buyerBrokerPubkey: resolvedBuyerBroker,
    buyerBrokerBps,
    brokerAgreement: buyerBrokerAgreement,
    titleFeeBps,
  });

  const resolvedContractId = contractId !== null
    ? normalizeNonZeroHash32Hex(contractId, 'contractId')
    : sha256Hex(`Mastercoin/MlsEscrowContract/v1\0|${listing.listingId}|${buyer}|${arbiter}|${offerPriceAtomic}|${acceptedAtUnix}`);

  return {
    type: 'MlsEscrowContract',
    version: PROPERTY_DOSSIER_VERSION,
    contractId: resolvedContractId,
    listingId: listing.listingId,
    vaultId: listing.vaultId,
    network: listing.network,
    sellerPubkey: listing.sellerPubkey,
    buyerPubkey: buyer,
    escrowArbiterPubkey: arbiter,
    listingBrokerPubkey: listing.listingBrokerPubkey,
    listingBrokerBps: listing.listingBrokerBps,
    buyerBrokerPubkey: resolvedBuyerBroker ? normalizeCompressedPubkey(resolvedBuyerBroker, 'buyerBrokerPubkey') : null,
    buyerBrokerBps,
    brokerAgreement: buyerBrokerAgreement,
    titleFeeBps,
    offerPriceAtomic,
    earnestMoneyAtomic,
    acceptedAtUnix,
    inspectionDeadlineUnix,
    appraisalDeadlineUnix,
    financingDeadlineUnix,
    closingDeadlineUnix,
    payouts,
  };
}

/**
 * Strict 4-contingency closing gate matching `MlsClosingEngine::verify_all_contingencies`
 * (`property_mls.rs:2483-2537`):
 * - Strictly requires boolean `signed === true` (rejects `'false'`, truthy strings, numbers)
 * - Exact authorized signer per kind (`buyerPubkey` for Inspection/Appraisal/Financing;
 *   `escrowArbiterPubkey` for TitleAndLienCleared)
 * - Unique non-empty `signoffId` across all 4 contingencies
 * - Exact `contractId`, `listingId`, `vaultId`, `network` binding match
 * - Strict timestamp window: `contract.acceptedAtUnix <= signedAtUnix <= deadlineUnix`.
 */
export function evaluateClosingGate(contract, signoffs) {
  if (!contract || contract.type !== 'MlsEscrowContract') {
    throw new Error('valid MlsEscrowContract required');
  }
  if (!Array.isArray(signoffs)) {
    throw new Error('signoffs must be an array');
  }

  const expectedRules = {
    InspectionCleared: {
      signer: contract.buyerPubkey,
      deadline: contract.inspectionDeadlineUnix,
    },
    AppraisalCleared: {
      signer: contract.buyerPubkey,
      deadline: contract.appraisalDeadlineUnix,
    },
    FinancingCleared: {
      signer: contract.buyerPubkey,
      deadline: contract.financingDeadlineUnix,
    },
    TitleAndLienCleared: {
      signer: contract.escrowArbiterPubkey,
      deadline: contract.closingDeadlineUnix,
    },
  };

  const errors = [];
  const clearedByKind = new Map();
  const seenSignoffIds = new Set();

  for (const s of signoffs) {
    if (!s || typeof s !== 'object') {
      errors.push('malformed signoff entry');
      continue;
    }
    if (!CONTINGENCY_SET.has(s.kind)) {
      errors.push(`unknown contingency kind '${String(s.kind)}'`);
      continue;
    }
    if (s.signed !== true) {
      errors.push(`contingency ${s.kind} is not strictly signed (signed !== true)`);
      continue;
    }
    if (clearedByKind.has(s.kind)) {
      errors.push(`duplicate contingency entry for ${s.kind}`);
      continue;
    }
    if (typeof s.signoffId !== 'string' || s.signoffId.trim().length === 0) {
      errors.push(`contingency ${s.kind} missing signoffId`);
      continue;
    }
    if (seenSignoffIds.has(s.signoffId)) {
      errors.push(`duplicate signoffId '${s.signoffId}' detected on ${s.kind}`);
      continue;
    }
    seenSignoffIds.add(s.signoffId);

    if (typeof s.signature !== 'string' || s.signature.trim().length === 0) {
      errors.push(`contingency ${s.kind} missing signature`);
      continue;
    }
    if (!isValidCompressedPubkey(s.signerPubkey)) {
      errors.push(`contingency ${s.kind} has invalid signerPubkey`);
      continue;
    }
    const rule = expectedRules[s.kind];
    if (s.signerPubkey.toLowerCase() !== rule.signer) {
      errors.push(`contingency ${s.kind} signed by unauthorized signer`);
      continue;
    }
    if (
      s.contractId !== contract.contractId ||
      s.listingId !== contract.listingId ||
      s.vaultId !== contract.vaultId ||
      s.network !== contract.network
    ) {
      errors.push(`contingency ${s.kind} binding mismatch (contractId/listingId/vaultId/network)`);
      continue;
    }
    if (typeof s.signedAtUnix !== 'number' || !Number.isInteger(s.signedAtUnix)) {
      errors.push(`contingency ${s.kind} signedAtUnix must be an integer`);
      continue;
    }
    if (s.signedAtUnix < contract.acceptedAtUnix) {
      errors.push(`contingency ${s.kind} signed before contract acceptedAtUnix`);
      continue;
    }
    if (s.signedAtUnix > rule.deadline) {
      errors.push(`contingency ${s.kind} signed after deadline`);
      continue;
    }

    clearedByKind.set(s.kind, s);
  }

  const missing = CONTINGENCY_KINDS.filter((k) => !clearedByKind.has(k));
  return {
    ready: missing.length === 0 && errors.length === 0,
    signedCount: clearedByKind.size,
    missing,
    errors,
    clearedKinds: [...clearedByKind.keys()],
  };
}

export function canClose(contract, signoffs) {
  return evaluateClosingGate(contract, signoffs).ready;
}

export function finalizeAtomicClosing({
  contract,
  signoffs,
  sellerDossier,
  toVaultId,
  closedAtUnix,
} = {}) {
  const gate = evaluateClosingGate(contract, signoffs);
  if (!gate.ready) {
    const detail = [...gate.missing.map((m) => `missing ${m}`), ...gate.errors].join('; ');
    throw new Error(`cannot finalize atomic closing: ${detail}`);
  }
  validatePositiveUnix('closedAtUnix', closedAtUnix);
  if (closedAtUnix < contract.acceptedAtUnix || closedAtUnix > contract.closingDeadlineUnix) {
    throw new Error('closedAtUnix outside contract closing window');
  }

  const payouts = computeClosingSplit({
    offerPriceAtomic: contract.offerPriceAtomic,
    earnestMoneyAtomic: contract.earnestMoneyAtomic,
    listingBrokerPubkey: contract.listingBrokerPubkey,
    listingBrokerBps: contract.listingBrokerBps,
    buyerBrokerPubkey: contract.buyerBrokerPubkey,
    buyerBrokerBps: contract.buyerBrokerBps,
    brokerAgreement: contract.brokerAgreement,
    titleFeeBps: contract.titleFeeBps,
  });

  const transferredBuyerDossier = transferPropertyDossier(sellerDossier, {
    toOwnerPubkey: contract.buyerPubkey,
    toVaultId,
    vaultStatus: sellerDossier.vaultStatus,
    legalHoldActive: sellerDossier.legalHoldActive,
  });

  const closingDigestHex = sha256Hex(
    concatBytes(
      utf8Bytes(MLS_CLOSING_DIGEST_DOMAIN),
      new Uint8Array([PROPERTY_DOSSIER_VERSION]),
      hexToBytes(contract.contractId, 32),
      hexToBytes(contract.listingId, 32),
      encodeLpStr(contract.vaultId),
      encodeLpStr(contract.network),
      hexToBytes(contract.sellerPubkey, 33),
      hexToBytes(contract.buyerPubkey, 33),
      hexToBytes(contract.escrowArbiterPubkey, 33),
      encodeU64BE(payouts.offerPriceAtomic),
      encodeU64BE(payouts.earnestMoneyAtomic),
      encodeU64BE(payouts.remainingCashToCloseAtomic),
      encodeU64BE(payouts.sellerNetAtomic),
      encodeU64BE(payouts.listingBrokerFeeAtomic),
      encodeU64BE(payouts.buyerBrokerFeeAtomic),
      encodeU64BE(payouts.titleFeeAtomic),
      encodeU64BE(payouts.mlsPlatformCutAtomic),
      encodeU64BE(closedAtUnix),
    ),
  );

  return {
    type: 'MlsClosingSettlement',
    contractId: contract.contractId,
    listingId: contract.listingId,
    fromVaultId: contract.vaultId,
    toVaultId,
    closedAtUnix,
    closingDigestHex,
    payouts,
    transferredBuyerDossier,
  };
}

// ============================================================================
// Formula-Safe RFC-4180 CSV Export (Headers AND Cells Neutralized)
// ============================================================================

export function escapeCsvCell(value) {
  const raw = typeof value === 'bigint' ? value.toString() : String(value ?? '');
  // Collapse newlines, tabs, and all control characters to single spaces BEFORE formula check
  const collapsed = raw.replace(/[\r\n\t\x0b\x0c\u0000-\u001f\u007f-\u009f]/g, ' ');
  const trimmed = collapsed.replace(/^[\s\u0000-\u001f\u007f-\u009f]+/, '');
  const neutralized = /^[=+\-@|]/.test(trimmed) ? `'${collapsed}` : collapsed;
  if (/[",]/.test(neutralized) || neutralized !== collapsed || raw !== collapsed) {
    return `"${neutralized.replace(/"/g, '""')}"`;
  }
  return neutralized;
}

export function toCsv(rows) {
  if (!Array.isArray(rows) || rows.length === 0) {
    return '';
  }
  const headers = Object.keys(rows[0]);
  const headerLine = headers.map((h) => escapeCsvCell(h)).join(',');
  const bodyLines = rows.map((row) =>
    headers.map((h) => escapeCsvCell(row && typeof row === 'object' ? row[h] : '')).join(','),
  );
  return [headerLine, ...bodyLines].join('\n');
}

export const PropertyDossier = Object.freeze({
  create: createPropertyDossier,
  addEvent: addDossierEvent,
  addPersonalRecord,
  addPropertyAsset,
  sealDcanAnchor: sealDossierDcanAnchor,
});

export const PropertyHealthReport = Object.freeze({
  compute: computePropertyHealthReport,
  create: computePropertyHealthReport,
});

export const OpenMlsRegistry = Object.freeze({
  name: 'OpenMlsRegistry',
  mlsCutBps: MLS_CUT_BPS,
  createListing: createMlsListing,
  sealDcanAnchor: sealMlsRegistryDcanAnchor,
});
