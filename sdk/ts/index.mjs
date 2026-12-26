// @mastercoin/sdk — Zero-dependency ESM wrapper around Rust mastercoin-wasm
// Works identically in Node.js 20+ and modern browsers (macOS, Linux, Windows, Android, iOS).

const encoder = new TextEncoder();
const decoder = new TextDecoder();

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

export class MastercoinSdk {
  constructor(wasmInstance) {
    this._e = wasmInstance.exports;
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
      let end = ptr;
      while (mem[end] !== 0) end++;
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
    const encoded = encoder.encode(input);
    const total = encoded.length + 1;
    const ptr = this._e.wasm_alloc(total);
    if (!ptr) throw new MastercoinSdkError("WASM allocation failed");
    try {
      const mem = new Uint8Array(this._e.memory.buffer);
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
    const payload = {
      passphrase,
      pool_addr: poolAddr,
      entropy_hex: randomHex(32),
      salt_hex: randomHex(16),
    };
    if (kdfRounds !== undefined) payload.kdf_rounds = kdfRounds;
    return this._callStr(this._e.wasm_wallet_create, JSON.stringify(payload));
  }

  unlockMcw({ mcwBase64, passphrase, poolAddr } = {}) {
    const payload = { mcw_base64: mcwBase64, passphrase };
    if (poolAddr) payload.pool_addr = poolAddr;
    return this._callStr(this._e.wasm_wallet_unlock_mcw, JSON.stringify(payload));
  }

  restoreWallet({ mnemonic, recoveryCode, passphrase, poolAddr = "127.0.0.1:18700", kdfRounds } = {}) {
    const payload = {
      passphrase,
      pool_addr: poolAddr,
      salt_hex: randomHex(16),
    };
    if (mnemonic) payload.mnemonic = mnemonic;
    if (recoveryCode) payload.recovery_code = recoveryCode;
    if (kdfRounds !== undefined) payload.kdf_rounds = kdfRounds;
    return this._callStr(this._e.wasm_wallet_restore, JSON.stringify(payload));
  }

  lockWallet(handle) {
    return this._readAndFree(this._e.wasm_wallet_lock(handle));
  }

  deriveSubaddress(handle, account = 0, index = 1) {
    return this._readAndFree(this._e.wasm_wallet_subaddress(handle, account, index));
  }

  validateAddress(address) {
    return this._callStr(this._e.wasm_validate_address, String(address ?? ""));
  }

  buildPaymentUri({ recipient, assetId, amountAtomic, rails, clearinghouse, label, memo, expiresAtUnix } = {}) {
    const payload = { recipient };
    if (assetId !== undefined) payload.asset_id = assetId;
    if (amountAtomic !== undefined) payload.amount_atomic = amountAtomic;
    if (rails) payload.rails = Array.isArray(rails) ? rails.join(",") : rails;
    if (clearinghouse) payload.clearinghouse = clearinghouse;
    if (label) payload.label = label;
    if (memo) payload.memo = memo;
    if (expiresAtUnix !== undefined) payload.expires_at_unix = expiresAtUnix;
    return this._callStr(this._e.wasm_build_payment_uri, JSON.stringify(payload));
  }

  estimateSend({ rail = "shielded_pq", feeRateSatVb = 5, requireQuantumSafe = false, sourceIsShielded = true } = {}) {
    return this._callStr(
      this._e.wasm_estimate_send,
      JSON.stringify({
        rail,
        fee_rate_sat_vb: feeRateSatVb,
        require_quantum_safe: requireQuantumSafe,
        source_is_shielded: sourceIsShielded,
      })
    );
  }
}
