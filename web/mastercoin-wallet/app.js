// Mastercoin Standalone Web Wallet — Zero-dep Browser WASM + IndexedDB MCW1 PWA

const DB_NAME = "mastercoin_web_vault_v1";
const STORE_NAME = "vault";
const MCW_KEY = "mcw_base64";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function randomHex(byteLen) {
  const bytes = new Uint8Array(byteLen);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function openVaultDb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE_NAME);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function idbGet(key) {
  const db = await openVaultDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, "readonly");
    const req = tx.objectStore(STORE_NAME).get(key);
    req.onsuccess = () => resolve(req.result ?? null);
    req.onerror = () => reject(req.error);
  });
}

async function idbSet(key, val) {
  const db = await openVaultDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, "readwrite");
    tx.objectStore(STORE_NAME).put(val, key);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

async function idbDelete(key) {
  const db = await openVaultDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, "readwrite");
    tx.objectStore(STORE_NAME).delete(key);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

class MastercoinWasm {
  constructor(instance) {
    this.e = instance.exports;
  }

  static async load(url = "./mastercoin_wasm.wasm") {
    const resp = await fetch(url);
    if (!resp.ok) throw new Error(`Failed to fetch ${url}: ${resp.status}`);
    const bytes = await resp.arrayBuffer();
    const { instance } = await WebAssembly.instantiate(bytes, {});
    return new MastercoinWasm(instance);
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

  version() { return this._readAndFree(this.e.wasm_version()); }
  createWallet(passphrase) {
    return this._callStr(
      this.e.wasm_wallet_create,
      JSON.stringify({ passphrase, entropy_hex: randomHex(32), salt_hex: randomHex(16) })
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
  lockWallet(handle) { return this._readAndFree(this.e.wasm_wallet_lock(handle)); }
  deriveSubaddress(handle, account, index) {
    return this._readAndFree(this.e.wasm_wallet_subaddress(handle, account, index));
  }
  validateAddress(addr) { return this._callStr(this.e.wasm_validate_address, addr); }
  buildPaymentUri(params) { return this._callStr(this.e.wasm_build_payment_uri, JSON.stringify(params)); }
  estimateSend(params) { return this._callStr(this.e.wasm_estimate_send, JSON.stringify(params)); }
}

const $ = (id) => document.getElementById(id);
let wasm = null;
let session = null;
let nextSubIdx = 1;

function showBanner(msg, isErr = false) {
  const b = $("banner");
  b.textContent = msg;
  b.classList.toggle("error", isErr);
  b.classList.remove("hidden");
}

function scrubSessionSecrets() {
  if (session) {
    delete session.mnemonic;
    delete session.recovery_code;
  }
  const backupText = $("backup-mnemonic");
  if (backupText) backupText.textContent = "";
  const backupBox = $("backup-box");
  if (backupBox) backupBox.classList.add("hidden");
}

function showUnlocked(sess, mnemonicOnce = null) {
  // The WASM create/restore result carries the plaintext mnemonic and
  // recovery code exactly once for the backup dialog. Never retain them
  // on the long-lived module-scoped session object.
  if (sess) {
    delete sess.mnemonic;
    delete sess.recovery_code;
  }
  session = sess;
  nextSubIdx = 1;
  $("view-locked").classList.add("hidden");
  $("view-unlocked").classList.remove("hidden");
  $("vault-fp").textContent = `Fingerprint: ${sess.seed_fingerprint}`;
  $("primary-addr").value = sess.address;
  $("subaddr-list").replaceChildren();
  $("uri-output").textContent = "";
  $("uri-output").classList.add("hidden");
  if (mnemonicOnce) {
    $("backup-mnemonic").textContent = mnemonicOnce;
    $("backup-box").classList.remove("hidden");
  } else {
    $("backup-mnemonic").textContent = "";
    $("backup-box").classList.add("hidden");
  }
  refreshEstimate();
}

function scrubUnlockedDomAndLock() {
  if (session && wasm) {
    try {
      wasm.lockWallet(session.handle);
    } catch (_) {}
  }
  scrubSessionSecrets();
  session = null;
  nextSubIdx = 1;
  $("backup-mnemonic").textContent = "";
  $("backup-box").classList.add("hidden");
  $("primary-addr").value = "";
  $("subaddr-list").replaceChildren();
  $("uri-output").textContent = "";
  $("uri-output").classList.add("hidden");
  $("vault-fp").textContent = "Fingerprint: —";
}

function refreshEstimate() {
  if (!wasm) return;
  try {
    const est = wasm.estimateSend({
      rail: $("send-rail").value,
      fee_rate_sat_vb: 5,
      require_quantum_safe: $("req-qs").checked,
      source_is_shielded: true,
    });
    $("send-estimate").textContent = JSON.stringify(est, null, 2);
  } catch (e) {
    $("send-estimate").textContent = String(e);
  }
}

async function boot() {
  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.register("./sw.js").catch(() => {});
  }
  try {
    wasm = await MastercoinWasm.load("./mastercoin_wasm.wasm");
    const v = wasm.version();
    $("wasm-status").textContent = `WASM v${v.abi_version} Ready (${v.crate_version})`;
  } catch (e) {
    $("wasm-status").textContent = "WASM Load Error";
    showBanner(`Run ./build.sh first to compile mastercoin_wasm.wasm (${e.message})`, true);
    return;
  }

  const saved = await idbGet(MCW_KEY);
  document.querySelectorAll("[data-auth-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("[data-auth-tab]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      const target = btn.dataset.authTab;
      ["create", "unlock", "restore"].forEach((id) => {
        $(`form-${id}`).classList.toggle("hidden", id !== target);
      });
    });
  });
  if (saved) $("tab-unlock").click();

  $("form-create").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const p1 = $("create-pass").value;
    const p2 = $("create-pass2").value;
    if (p1 !== p2) return showBanner("Passphrases do not match.", true);
    try {
      const created = wasm.createWallet(p1);
      await idbSet(MCW_KEY, created.mcw_base64);
      showBanner(`Created encrypted MCW1 vault (${created.mcw_bytes} B).`);
      showUnlocked(created, created.mnemonic);
    } catch (e) {
      showBanner(e.message, true);
    } finally {
      $("create-pass").value = "";
      $("create-pass2").value = "";
    }
  });

  $("form-unlock").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const pass = $("unlock-pass").value;
    $("unlock-pass").value = "";
    try {
      const mcw = await idbGet(MCW_KEY);
      if (!mcw) return showBanner("No saved MCW1 vault in IndexedDB.", true);
      const unlocked = wasm.unlockMcw(mcw, pass);
      showBanner(`Vault unlocked (${unlocked.seed_fingerprint}).`);
      showUnlocked(unlocked);
    } catch (e) {
      showBanner(e.message, true);
    }
  });

  $("form-restore").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const secret = $("restore-secret").value;
    const pass = $("restore-pass").value;
    $("restore-secret").value = "";
    $("restore-pass").value = "";
    try {
      const restored = wasm.restoreWallet(secret, pass);
      await idbSet(MCW_KEY, restored.mcw_base64);
      showBanner(`Restored & sealed encrypted MCW1 vault (${restored.seed_fingerprint}).`);
      showUnlocked(restored);
    } catch (e) {
      showBanner(e.message, true);
    }
  });

  $("btn-dismiss-backup").addEventListener("click", () => {
    // Acknowledging the backup must erase the plaintext mnemonic /
    // recovery code from the DOM and from the session object alike.
    scrubSessionSecrets();
  });

  $("btn-lock").addEventListener("click", () => {
    scrubUnlockedDomAndLock();
    $("view-unlocked").classList.add("hidden");
    $("view-locked").classList.remove("hidden");
    $("tab-unlock").click();
    showBanner("Vault locked & WASM key memory zeroized.");
  });

  window.addEventListener("pagehide", () => {
    scrubUnlockedDomAndLock();
  });

  $("btn-copy-addr").addEventListener("click", async () => {
    await navigator.clipboard.writeText($("primary-addr").value);
    showBanner("Copied universal msc1... address.");
  });

  $("btn-derive-sub").addEventListener("click", () => {
    if (!session) return;
    const sub = wasm.deriveSubaddress(session.handle, 0, nextSubIdx++);
    const el = document.createElement("div");
    el.className = "mono-box";
    el.textContent = `Account #0 / Index #${sub.index}\n${sub.address}`;
    $("subaddr-list").prepend(el);
  });

  $("btn-build-uri").addEventListener("click", () => {
    if (!session) return;
    try {
      const res = wasm.buildPaymentUri({
        recipient: session.address,
        asset_id: Number($("uri-asset").value) || 1,
        amount_atomic: Number($("uri-amount").value) || 100000000,
        rails: $("uri-rails").value,
      });
      $("uri-output").textContent = res.uri;
      $("uri-output").classList.remove("hidden");
    } catch (e) {
      showBanner(e.message, true);
    }
  });

  $("send-addr").addEventListener("input", () => {
    const val = $("send-addr").value.trim();
    if (!val) {
      $("addr-classification").textContent = "Enter an address to classify rail, privacy, and quantum safety.";
      return;
    }
    const cls = wasm.validateAddress(val);
    $("addr-classification").textContent = cls.valid
      ? `${cls.label} · Quantum-Safe: ${cls.quantum_safe ? "YES" : "NO"} · Private: ${cls.private ? "YES" : "NO"}`
      : `Invalid address: ${cls.error}`;
  });
  $("send-rail").addEventListener("change", refreshEstimate);
  $("req-qs").addEventListener("change", refreshEstimate);

  $("btn-download-mcw").addEventListener("click", async () => {
    const mcw = await idbGet(MCW_KEY);
    if (!mcw) return showBanner("No MCW1 vault saved.", true);
    const blob = new Blob([mcw], { type: "text/plain" });
    const url = URL.createObjectURL(blob);
    try {
      const a = document.createElement("a");
      a.href = url;
      a.download = `mastercoin-vault-${session?.seed_fingerprint || "backup"}.mcw.b64`;
      a.click();
    } finally {
      setTimeout(() => URL.revokeObjectURL(url), 10_000);
    }
  });

  $("btn-wipe-vault").addEventListener("click", async () => {
    scrubUnlockedDomAndLock();
    await idbDelete(MCW_KEY);
    $("view-unlocked").classList.add("hidden");
    $("view-locked").classList.remove("hidden");
    showBanner("Local browser MCW1 vault wiped.");
  });
}

boot();
