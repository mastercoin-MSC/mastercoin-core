// Zero-dependency ES module wrapper for Mastercoin's std-only Rust WASM core.

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function randomHex(byteLen) {
  const bytes = new Uint8Array(byteLen);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export class MastercoinWasm {
  constructor(instance) {
    this.e = instance.exports;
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
    if (!ptr) throw new Error("WASM returned null pointer");
    try {
      const mem = new Uint8Array(this.e.memory.buffer);
      let end = ptr;
      while (mem[end] !== 0) end++;
      const text = decoder.decode(mem.subarray(ptr, end));
      const parsed = JSON.parse(text);
      if (!parsed.ok) throw new Error(parsed.error || "WASM call failed");
      return parsed;
    } finally {
      this.e.wasm_free_string(ptr);
    }
  }

  _callStr(fn, input) {
    const encoded = encoder.encode(input);
    const total = encoded.length + 1;
    const ptr = this.e.wasm_alloc(total);
    if (!ptr) throw new Error("WASM allocation failed");
    try {
      const mem = new Uint8Array(this.e.memory.buffer);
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
