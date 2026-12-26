// @mastercoin/sdk — Zero-dependency ESM wrapper around Rust mastercoin-wasm
// Works identically in Node.js 20+ and modern browsers (macOS, Linux, Windows, Android, iOS).

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const U32_MAX = 0xffff_ffff;
const U64_MAX = 18446744073709551615n;

const REQUIRED_WASM_EXPORTS = [
  "wasm_alloc",
  "wasm_free",
  "wasm_free_string",
  "wasm_version",
  "wasm_wallet_create",
  "wasm_wallet_unlock_mcw",
  "wasm_wallet_restore",
  "wasm_wallet_lock",
  "wasm_wallet_subaddress",
  "wasm_validate_address",
  "wasm_build_payment_uri",
  "wasm_estimate_send",
];

function randomHex(byteLen) {
  const bytes = new Uint8Array(byteLen);
  globalThis.crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export class MastercoinSdkError extends Error {
  constructor(message) {
    super(message);
    this.name = "MastercoinSdkError";
  }
}

function assertNoNul(value, name) {
  if (typeof value !== "string") {
    throw new MastercoinSdkError(`${name} must be a string`);
  }
  if (value.includes("\0")) {
    throw new MastercoinSdkError(`${name} must not contain NUL bytes`);
  }
  return value;
}

function assertU32(value, name, { min = 0 } = {}) {
  if (typeof value !== "number" || !Number.isInteger(value) || value < min || value > U32_MAX) {
    throw new MastercoinSdkError(`${name} must be an integer in [${min}, ${U32_MAX}]`);
  }
  return value;
}

/**
 * Validate a non-negative 64-bit integer from number, bigint, or canonical decimal string
 * and return its exact base-10 string representation (no IEEE-754 precision loss).
 */
export function parseU64Decimal(value, name) {
  if (typeof value === "number") {
    if (!Number.isInteger(value) || value < 0 || !Number.isSafeInteger(value)) {
      throw new MastercoinSdkError(
        `${name} must be a non-negative safe integer (use BigInt or decimal string above 2^53 - 1)`
      );
    }
    return String(value);
  }
  if (typeof value === "bigint") {
    if (value < 0n || value > U64_MAX) {
      throw new MastercoinSdkError(`${name} must be in [0, ${U64_MAX}]`);
    }
    return value.toString(10);
  }
  if (typeof value === "string") {
    if (!/^\d+$/.test(value)) {
      throw new MastercoinSdkError(`${name} must be a canonical unsigned decimal integer`);
    }
    const parsed = BigInt(value);
    if (parsed > U64_MAX) {
      throw new MastercoinSdkError(`${name} exceeds u64::MAX (${U64_MAX})`);
    }
    return parsed.toString(10);
  }
  throw new MastercoinSdkError(`${name} must be a non-negative integer, bigint, or decimal string`);
}

function stringifyWithRawU64(obj, rawU64Fields) {
  const base = JSON.stringify(obj);
  const extras = Object.entries(rawU64Fields)
    .filter(([, v]) => v !== undefined)
    .map(([k, v]) => `${JSON.stringify(k)}:${v}`);
  if (extras.length === 0) return base;
  return base === "{}" ? `{${extras.join(",")}}` : `${base.slice(0, -1)},${extras.join(",")}}`;
}

export class MastercoinSdk {
  constructor(wasmInstance) {
    const exportsObj = wasmInstance?.exports;
    if (!exportsObj || typeof exportsObj !== "object") {
      throw new MastercoinSdkError("Invalid WASM instance: missing exports");
    }
    if (!exportsObj.memory || !(exportsObj.memory.buffer instanceof ArrayBuffer)) {
      throw new MastercoinSdkError("Invalid WASM instance: missing linear memory export");
    }
    for (const fnName of REQUIRED_WASM_EXPORTS) {
      if (typeof exportsObj[fnName] !== "function") {
        throw new MastercoinSdkError(`Invalid WASM instance: missing required export '${fnName}'`);
      }
    }
    this._e = exportsObj;
  }

  /** Instantiate from raw .wasm bytes (ArrayBuffer or Uint8Array). */
  static async fromBytes(bytes) {
    const { instance } = await WebAssembly.instantiate(bytes, {});
    return new MastercoinSdk(instance);
  }

  /** Instantiate from a URL (browser or Node fetch). */
  static async fromUrl(url) {
    const resp = await fetch(url);
    if (!resp.ok) {
      throw new MastercoinSdkError(`Failed to fetch WASM at ${url}: HTTP ${resp.status}`);
    }
    return MastercoinSdk.fromBytes(await resp.arrayBuffer());
  }

  /** Instantiate from a local filesystem path (Node.js). */
  static async fromFile(filePath) {
    const fs = await import("node:fs/promises");
    const buf = await fs.readFile(filePath);
    return MastercoinSdk.fromBytes(buf);
  }

  _readAndFree(ptr) {
    if (!ptr) throw new MastercoinSdkError("WASM returned null pointer");
    try {
      const mem = new Uint8Array(this._e.memory.buffer);
      if (typeof ptr !== "number" || !Number.isInteger(ptr) || ptr < 0 || ptr >= mem.length) {
        throw new MastercoinSdkError("WASM returned out-of-bounds pointer");
      }
      let end = ptr;
      while (end < mem.length && mem[end] !== 0) end++;
      if (end >= mem.length) {
        throw new MastercoinSdkError("WASM returned unterminated C string");
      }
      const parsed = JSON.parse(decoder.decode(mem.subarray(ptr, end)));
      if (!parsed.ok) {
        throw new MastercoinSdkError(parsed.error || "Mastercoin WASM error");
      }
      return parsed;
    } finally {
      this._e.wasm_free_string(ptr);
    }
  }

  _callStr(fn, input) {
    assertNoNul(input, "input");
    const encoded = encoder.encode(input);
    const total = encoded.length + 1;
    const ptr = this._e.wasm_alloc(total);
    if (!ptr) throw new MastercoinSdkError("WASM allocation failed");
    try {
      const mem = new Uint8Array(this._e.memory.buffer);
      if (ptr < 0 || ptr + total > mem.length) {
        throw new MastercoinSdkError("WASM allocation out of bounds");
      }
      mem.set(encoded, ptr);
      mem[ptr + encoded.length] = 0;
      return this._readAndFree(fn(ptr));
    } finally {
      this._e.wasm_free(ptr, total);
    }
  }

  version() {
    return this._readAndFree(this._e.wasm_version());
  }

  createWallet({ passphrase, poolAddr = "127.0.0.1:18700", kdfRounds } = {}) {
    assertNoNul(passphrase, "passphrase");
    assertNoNul(poolAddr, "poolAddr");
    const payload = {
      passphrase,
      pool_addr: poolAddr,
      entropy_hex: randomHex(32),
      salt_hex: randomHex(16),
    };
    if (kdfRounds !== undefined) {
      payload.kdf_rounds = assertU32(kdfRounds, "kdfRounds", { min: 1 });
    }
    return this._callStr(this._e.wasm_wallet_create, JSON.stringify(payload));
  }

  unlockMcw({ mcwBase64, passphrase, poolAddr } = {}) {
    assertNoNul(mcwBase64, "mcwBase64");
    assertNoNul(passphrase, "passphrase");
    const payload = { mcw_base64: mcwBase64, passphrase };
    if (poolAddr !== undefined) {
      assertNoNul(poolAddr, "poolAddr");
      if (poolAddr) payload.pool_addr = poolAddr;
    }
    return this._callStr(this._e.wasm_wallet_unlock_mcw, JSON.stringify(payload));
  }

  restoreWallet({ mnemonic, recoveryCode, passphrase, poolAddr = "127.0.0.1:18700", kdfRounds } = {}) {
    assertNoNul(passphrase, "passphrase");
    assertNoNul(poolAddr, "poolAddr");
    const payload = {
      passphrase,
      pool_addr: poolAddr,
      salt_hex: randomHex(16),
    };
    if (mnemonic !== undefined) {
      assertNoNul(mnemonic, "mnemonic");
      if (mnemonic) payload.mnemonic = mnemonic;
    }
    if (recoveryCode !== undefined) {
      assertNoNul(recoveryCode, "recoveryCode");
      if (recoveryCode) payload.recovery_code = recoveryCode;
    }
    if (kdfRounds !== undefined) {
      payload.kdf_rounds = assertU32(kdfRounds, "kdfRounds", { min: 1 });
    }
    return this._callStr(this._e.wasm_wallet_restore, JSON.stringify(payload));
  }

  lockWallet(handle) {
    assertU32(handle, "handle", { min: 1 });
    return this._readAndFree(this._e.wasm_wallet_lock(handle));
  }

  deriveSubaddress(handle, account = 0, index = 1) {
    assertU32(handle, "handle", { min: 1 });
    assertU32(account, "account", { min: 0 });
    assertU32(index, "index", { min: 0 });
    return this._readAndFree(this._e.wasm_wallet_subaddress(handle, account, index));
  }

  validateAddress(address) {
    if (address === null || address === undefined) {
      return this._callStr(this._e.wasm_validate_address, "");
    }
    assertNoNul(address, "address");
    return this._callStr(this._e.wasm_validate_address, address);
  }

  buildPaymentUri({ recipient, assetId, amountAtomic, rails, clearinghouse, label, memo, expiresAtUnix } = {}) {
    assertNoNul(recipient, "recipient");
    const payload = { recipient };
    const rawU64 = {};
    if (assetId !== undefined) {
      payload.asset_id = assertU32(assetId, "assetId", { min: 0 });
    }
    if (amountAtomic !== undefined) {
      rawU64.amount_atomic = parseU64Decimal(amountAtomic, "amountAtomic");
    }
    if (rails !== undefined) {
      const railsStr = Array.isArray(rails)
        ? rails.map((r, i) => assertNoNul(r, `rails[${i}]`)).join(",")
        : assertNoNul(rails, "rails");
      if (railsStr) payload.rails = railsStr;
    }
    if (clearinghouse !== undefined) {
      assertNoNul(clearinghouse, "clearinghouse");
      if (clearinghouse) payload.clearinghouse = clearinghouse;
    }
    if (label !== undefined) {
      assertNoNul(label, "label");
      if (label) payload.label = label;
    }
    if (memo !== undefined) {
      assertNoNul(memo, "memo");
      if (memo) payload.memo = memo;
    }
    if (expiresAtUnix !== undefined) {
      rawU64.expires_at_unix = parseU64Decimal(expiresAtUnix, "expiresAtUnix");
    }
    return this._callStr(
      this._e.wasm_build_payment_uri,
      stringifyWithRawU64(payload, rawU64)
    );
  }

  estimateSend({ rail = "shielded_pq", feeRateSatVb = 5, requireQuantumSafe = false, sourceIsShielded = true } = {}) {
    assertNoNul(rail, "rail");
    assertU32(feeRateSatVb, "feeRateSatVb", { min: 1 });
    return this._callStr(
      this._e.wasm_estimate_send,
      JSON.stringify({
        rail,
        fee_rate_sat_vb: feeRateSatVb,
        require_quantum_safe: Boolean(requireQuantumSafe),
        source_is_shielded: Boolean(sourceIsShielded),
      })
    );
  }
}

// ---------------------------------------------------------------------------
// Zero-Dependency Bitcoin L1 Anchor Codecs (MCPP1 Private Perps & DCAN Ductor)
// ---------------------------------------------------------------------------

export const MCPP1_WIRE_BYTES = 76;
export const DEFAULT_PERPS_HALT_BLOCKS = 144n;
export const DCAN_WIRE_BYTES = 65;
export const MAX_DUCTOR_WITNESS_WINDOW = 50_000;

function toBytes(input, expectedLen, label) {
  let bytes;
  if (input instanceof Uint8Array) {
    bytes = input;
  } else if (typeof input === "string") {
    const clean = input.trim().toLowerCase().replace(/^0x/, "");
    if (!/^[0-9a-f]*$/.test(clean) || clean.length % 2 !== 0) {
      throw new MastercoinSdkError(`${label} must be valid hex or Uint8Array`);
    }
    bytes = new Uint8Array(clean.length / 2);
    for (let i = 0; i < bytes.length; i++) {
      bytes[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    }
  } else {
    throw new MastercoinSdkError(`${label} must be a Uint8Array or hex string`);
  }
  if (bytes.length !== expectedLen) {
    throw new MastercoinSdkError(
      `${label} must be exactly ${expectedLen} bytes, got ${bytes.length}`
    );
  }
  return bytes;
}

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function hexToFixedBytes(hexStr, expectedLen, name) {
  if (typeof hexStr !== "string") {
    throw new MastercoinSdkError(`${name} must be a hex string`);
  }
  const clean = hexStr.trim().toLowerCase().replace(/^0x/, "");
  if (clean.length !== expectedLen * 2 || !/^[0-9a-f]+$/.test(clean)) {
    throw new MastercoinSdkError(
      `${name} must be exactly ${expectedLen * 2} hex characters`
    );
  }
  const out = new Uint8Array(expectedLen);
  for (let i = 0; i < expectedLen; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function isAllZero(bytes) {
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] !== 0) return false;
  }
  return true;
}

function toBigIntU64(value, name) {
  return BigInt(parseU64Decimal(value, name));
}

/**
 * Decode and strictly validate a 76-byte Bitcoin L1 `MCPP1` Private Perps solvency checkpoint.
 * Enforces the Zero-Tollman invariant (`protocolFeeBps === 0`) and full-reserve insurance bound.
 */
export function decodeMcpp1Checkpoint(input) {
  const bytes = toBytes(input, MCPP1_WIRE_BYTES, "MCPP1 checkpoint");
  if (
    bytes[0] !== 0x4d || // 'M'
    bytes[1] !== 0x43 || // 'C'
    bytes[2] !== 0x50 || // 'P'
    bytes[3] !== 0x50 || // 'P'
    bytes[4] !== 0x31    // '1'
  ) {
    throw new MastercoinSdkError("Invalid MCPP1 checkpoint magic");
  }
  const version = bytes[5];
  if (version !== 1) {
    throw new MastercoinSdkError(`Unsupported MCPP1 checkpoint version ${version}`);
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const epoch = view.getBigUint64(6, false);
  const stateRoot = bytes.subarray(14, 46);
  const markPrice = view.getBigUint64(46, false);
  const vaultReservesAtomic = view.getBigUint64(54, false);
  const insuranceFundAtomic = view.getBigUint64(62, false);
  const accountCount = view.getUint32(70, false);
  const protocolFeeBps = view.getUint16(74, false);

  if (epoch === 0n) {
    throw new MastercoinSdkError("MCPP1 checkpoint epoch must be >= 1");
  }
  if (isAllZero(stateRoot)) {
    throw new MastercoinSdkError("MCPP1 checkpoint stateRoot must be non-zero");
  }
  if (markPrice === 0n) {
    throw new MastercoinSdkError("MCPP1 checkpoint markPrice must be > 0");
  }
  if (protocolFeeBps !== 0) {
    throw new MastercoinSdkError(
      `Zero-tollman violation: MCPP1 protocolFeeBps=${protocolFeeBps} != 0`
    );
  }
  if (insuranceFundAtomic > vaultReservesAtomic) {
    throw new MastercoinSdkError(
      "MCPP1 checkpoint insuranceFundAtomic exceeds vaultReservesAtomic"
    );
  }

  return {
    version,
    epoch,
    stateRootHex: bytesToHex(stateRoot),
    markPrice,
    vaultReservesAtomic,
    insuranceFundAtomic,
    accountCount,
    protocolFeeBps,
  };
}

/**
 * Encode a validated `MCPP1` Private Perps solvency checkpoint into its canonical 76-byte payload.
 */
export function encodeMcpp1Checkpoint({
  epoch,
  stateRootHex,
  markPrice,
  vaultReservesAtomic,
  insuranceFundAtomic,
  accountCount,
  protocolFeeBps = 0,
}) {
  const epochBi = toBigIntU64(epoch, "epoch");
  const markBi = toBigIntU64(markPrice, "markPrice");
  const vaultBi = toBigIntU64(vaultReservesAtomic, "vaultReservesAtomic");
  const insBi = toBigIntU64(insuranceFundAtomic, "insuranceFundAtomic");
  const countU32 = assertU32(accountCount, "accountCount", { min: 0 });
  if (!Number.isInteger(protocolFeeBps) || protocolFeeBps !== 0) {
    throw new MastercoinSdkError("Zero-tollman violation: protocolFeeBps must be 0");
  }
  if (epochBi === 0n) {
    throw new MastercoinSdkError("MCPP1 checkpoint epoch must be >= 1");
  }
  if (markBi === 0n) {
    throw new MastercoinSdkError("MCPP1 checkpoint markPrice must be > 0");
  }
  if (insBi > vaultBi) {
    throw new MastercoinSdkError("insuranceFundAtomic exceeds vaultReservesAtomic");
  }
  const rootBytes = hexToFixedBytes(stateRootHex, 32, "stateRootHex");
  if (isAllZero(rootBytes)) {
    throw new MastercoinSdkError("stateRootHex must be non-zero");
  }

  const out = new Uint8Array(MCPP1_WIRE_BYTES);
  out.set([0x4d, 0x43, 0x50, 0x50, 0x31, 0x01], 0);
  const view = new DataView(out.buffer);
  view.setBigUint64(6, epochBi, false);
  out.set(rootBytes, 14);
  view.setBigUint64(46, markBi, false);
  view.setBigUint64(54, vaultBi, false);
  view.setBigUint64(62, insBi, false);
  view.setUint32(70, countU32, false);
  view.setUint16(74, 0, false);
  return out;
}

/**
 * Trustlessly evaluate whether a Private Perps operator has triggered unilateral L1 force-exit
 * due to a missed checkpoint halt window (>= haltBlocks) or epoch equivocation.
 */
export function evaluatePerpsHaltStatus({
  checkpointBlockHeight,
  tipHeight,
  haltBlocks = DEFAULT_PERPS_HALT_BLOCKS,
  equivocated = false,
}) {
  const cpH = toBigIntU64(checkpointBlockHeight, "checkpointBlockHeight");
  const tipH = toBigIntU64(tipHeight, "tipHeight");
  const haltB = toBigIntU64(haltBlocks, "haltBlocks");
  if (haltB === 0n) {
    throw new MastercoinSdkError("haltBlocks must be >= 1");
  }
  const blocksSinceCheckpoint = tipH > cpH ? tipH - cpH : 0n;
  const halted = blocksSinceCheckpoint >= haltB;
  const eq = Boolean(equivocated);
  const forceExitArmed = halted || eq;
  let reason;
  if (eq && halted) {
    reason = `FORCE-EXIT ARMED: operator equivocated and halted (${blocksSinceCheckpoint} >= ${haltB} blocks)`;
  } else if (eq) {
    reason = "FORCE-EXIT ARMED: operator equivocated on L1 checkpoint epoch";
  } else if (halted) {
    reason = `FORCE-EXIT ARMED: ${blocksSinceCheckpoint} blocks since checkpoint (>= ${haltB})`;
  } else {
    reason = `healthy: ${blocksSinceCheckpoint} blocks since checkpoint (< ${haltB})`;
  }
  return {
    blocksSinceCheckpoint,
    haltBlocks: haltB,
    equivocated: eq,
    forceExitArmed,
    reason,
  };
}

/**
 * Decode and strictly validate a 65-byte Bitcoin L1 `DCAN` v1 Ductor witness anchor payload.
 */
export function decodeDcanAnchor(input) {
  const bytes = toBytes(input, DCAN_WIRE_BYTES, "DCAN anchor");
  if (
    bytes[0] !== 0x44 || // 'D'
    bytes[1] !== 0x43 || // 'C'
    bytes[2] !== 0x41 || // 'A'
    bytes[3] !== 0x4e    // 'N'
  ) {
    throw new MastercoinSdkError("Invalid DCAN anchor magic");
  }
  const version = bytes[4];
  if (version !== 1) {
    throw new MastercoinSdkError(`Unsupported DCAN anchor version ${version}`);
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const epochSeq = view.getBigUint64(5, false);
  const entryCount = view.getUint32(13, false);
  const merkleRoot = bytes.subarray(17, 49);
  const profileDigest = bytes.subarray(49, 65);

  if (epochSeq === 0n) {
    throw new MastercoinSdkError("DCAN anchor epochSeq must be >= 1");
  }
  if (entryCount === 0 || entryCount > MAX_DUCTOR_WITNESS_WINDOW) {
    throw new MastercoinSdkError(
      `DCAN anchor entryCount ${entryCount} outside 1..=${MAX_DUCTOR_WITNESS_WINDOW}`
    );
  }
  if (isAllZero(merkleRoot)) {
    throw new MastercoinSdkError("DCAN anchor merkleRoot must be non-zero");
  }
  if (isAllZero(profileDigest)) {
    throw new MastercoinSdkError("DCAN anchor profileDigest must be non-zero");
  }

  return {
    version,
    epochSeq,
    entryCount,
    merkleRootHex: bytesToHex(merkleRoot),
    profileDigestHex: bytesToHex(profileDigest),
  };
}

