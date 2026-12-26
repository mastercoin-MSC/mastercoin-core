// Zero-dependency ES module wrapper for Mastercoin's std-only Rust WASM core.

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function randomHex(byteLen) {
  const bytes = new Uint8Array(byteLen);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

const REQUIRED_EXPORTS = [
  "memory",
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
];

export class MastercoinWasm {
  constructor(instance) {
    const exportsObj = instance && instance.exports;
    if (!exportsObj) {
      throw new Error("Invalid WebAssembly instance: missing exports");
    }
    for (const name of REQUIRED_EXPORTS) {
      if (!(name in exportsObj)) {
        throw new Error(`Invalid mastercoin_wasm module: missing export '${name}'`);
      }
    }
    this.e = exportsObj;
  }

  static async loadFromBytes(bytes) {
    const { instance } = await WebAssembly.instantiate(bytes, {});
    return new MastercoinWasm(instance);
  }

  static async load(url = "./mastercoin_wasm.wasm") {
    const resp = await fetch(url);
    if (!resp.ok) throw new Error(`Failed to fetch ${url}: ${resp.status}`);
    const bytes = await resp.arrayBuffer();
    return MastercoinWasm.loadFromBytes(bytes);
  }

  _readAndFree(ptr) {
    if (!Number.isInteger(ptr) || ptr <= 0) {
      throw new Error("WASM returned null pointer");
    }
    try {
      const mem = new Uint8Array(this.e.memory.buffer);
      if (ptr >= mem.length) {
        throw new Error("WASM string pointer out of bounds");
      }
      let end = ptr;
      while (end < mem.length && mem[end] !== 0) end++;
      if (end >= mem.length) {
        throw new Error("Unterminated string in WASM linear memory");
      }
      const text = decoder.decode(mem.subarray(ptr, end));
      const parsed = JSON.parse(text);
      if (!parsed.ok) throw new Error(parsed.error || "WASM call failed");
      return parsed;
    } finally {
      this.e.wasm_free_string(ptr);
    }
  }

  _callStr(fn, input) {
    if (typeof input !== "string") {
      throw new Error("WASM string input must be a string");
    }
    if (input.includes("\0")) {
      throw new Error("WASM input must not contain NUL bytes");
    }
    const encoded = encoder.encode(input);
    const total = encoded.length + 1;
    const ptr = this.e.wasm_alloc(total);
    if (!Number.isInteger(ptr) || ptr <= 0) throw new Error("WASM allocation failed");
    try {
      const mem = new Uint8Array(this.e.memory.buffer);
      if (ptr + total > mem.length) {
        throw new Error("WASM allocation exceeds linear memory bounds");
      }
      mem.set(encoded, ptr);
      mem[ptr + encoded.length] = 0;
      return this._readAndFree(fn(ptr));
    } finally {
      this.e.wasm_free(ptr, total);
    }
  }

  version() {
    return this._readAndFree(this.e.wasm_version());
  }

  createWallet(passphrase) {
    return this._callStr(
      this.e.wasm_wallet_create,
      JSON.stringify({
        passphrase,
        entropy_hex: randomHex(32),
        salt_hex: randomHex(16),
      })
    );
  }

  unlockMcw(mcwBase64, passphrase) {
    return this._callStr(
      this.e.wasm_wallet_unlock_mcw,
      JSON.stringify({ mcw_base64: mcwBase64, passphrase })
    );
  }

  restoreWallet(secret, passphrase) {
    const trimmed = secret.trim();
    const payload = { passphrase, salt_hex: randomHex(16) };
    if (trimmed.toLowerCase().startsWith("mscseed1")) {
      payload.recovery_code = trimmed;
    } else {
      payload.mnemonic = trimmed;
    }
    return this._callStr(this.e.wasm_wallet_restore, JSON.stringify(payload));
  }

  lockWallet(handle) {
    return this._readAndFree(this.e.wasm_wallet_lock(handle));
  }

  deriveSubaddress(handle, account, index) {
    return this._readAndFree(this.e.wasm_wallet_subaddress(handle, account, index));
  }

  validateAddress(addr) {
    return this._callStr(this.e.wasm_validate_address, addr);
  }

  buildPaymentUri(params) {
    return this._callStr(this.e.wasm_build_payment_uri, JSON.stringify(params));
  }
}
