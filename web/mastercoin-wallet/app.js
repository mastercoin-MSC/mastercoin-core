// Mastercoin Standalone Web Wallet — Zero-dep Browser WASM + IndexedDB MCW1 PWA

// A wallet must never run over plaintext HTTP (WebCrypto is unavailable
// there and the page/WASM can be tampered with in transit): redirect to
// HTTPS immediately, except on loopback where local development is safe.
if (
  typeof location !== "undefined" &&
  location.protocol === "http:" &&
  !["localhost", "127.0.0.1", "[::1]"].includes(location.hostname)
) {
  location.replace("https:" + location.href.slice("http:".length));
}

const DB_NAME = "mastercoin_web_vault_v1";
const STORE_NAME = "vault";
const MCW_KEY = "mcw_base64";
const NOTES_KEY = "private_notes_base64";

import {
  buildSignetSendParamsFromCommerce,
  inspectCommerceInput,
  TRUST_SIGNED_LINK,
  TRUST_UNVERIFIED_DRAFT,
} from "./commerce.js";
export { buildSignetSendParamsFromCommerce };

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

export async function idbGet(key) {
  const db = await openVaultDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, "readonly");
    const req = tx.objectStore(STORE_NAME).get(key);
    req.onsuccess = () => resolve(req.result ?? null);
    req.onerror = () => reject(req.error);
  });
}

async function idbPut(key, val) {
  const db = await openVaultDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, "readwrite");
    tx.objectStore(STORE_NAME).put(val, key);
    tx.oncomplete = () => resolve();
    tx.onabort = () => reject(tx.error || new Error("Could not save private notes"));
  });
}

async function idbDeleteKey(key) {
  const db = await openVaultDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, "readwrite");
    tx.objectStore(STORE_NAME).delete(key);
    tx.oncomplete = () => resolve();
    tx.onabort = () => reject(tx.error || new Error("Could not remove private notes"));
  });
}

function vaultRaceError() {
  const err = new Error("A wallet was just saved in another tab. Reload this page to unlock it.");
  err.name = "ConstraintError";
  return err;
}

function vaultChangedError() {
  return new Error("The saved wallet changed. Reload this page.");
}

function isVaultCiphertext(value) {
  return typeof value === "string" && value.length > 0;
}

// Every read, unlock, export, rewrite, and delete of an existing vault
// must see the same ciphertext this tab showed. shownVault changes only
// at boot and after this tab's own successful write or delete.
export async function readShownVault() {
  const stored = await idbGet(MCW_KEY);
  if (stored !== shownVault) {
    throw vaultChangedError();
  }
  return stored;
}

// New vaults must use add() so a second writer cannot overwrite the first.
// The write counts as saved only after the transaction completes.
export async function idbAddNew(key, val) {
  const db = await openVaultDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, "readwrite");
    const req = tx.objectStore(STORE_NAME).add(val, key);
    tx.oncomplete = () => resolve();
    tx.onabort = () => {
      if (req.error && req.error.name === "ConstraintError") reject(vaultRaceError());
      else reject(tx.error || req.error || new Error("Could not save the wallet"));
    };
  });
}

export async function idbReplaceIfMatch(key, expected, next) {
  if (!isVaultCiphertext(expected) || !isVaultCiphertext(next)) {
    throw vaultChangedError();
  }
  const db = await openVaultDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, "readwrite");
    const store = tx.objectStore(STORE_NAME);
    const req = store.get(key);
    let mismatch = false;
    req.onsuccess = () => {
      const current = req.result ?? null;
      if (current !== expected) {
        mismatch = true;
        tx.abort();
        return;
      }
      store.put(next, key);
    };
    tx.oncomplete = () => resolve();
    tx.onabort = () => {
      if (mismatch) reject(vaultChangedError());
      else reject(tx.error || req.error || new Error("Could not update the wallet"));
    };
  });
}

export async function idbDeleteIfMatch(key, expected) {
  if (!isVaultCiphertext(expected)) {
    throw vaultChangedError();
  }
  const db = await openVaultDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, "readwrite");
    const store = tx.objectStore(STORE_NAME);
    const req = store.get(key);
    let mismatch = false;
    req.onsuccess = () => {
      const current = req.result ?? null;
      if (current !== expected) {
        mismatch = true;
        tx.abort();
        return;
      }
      store.delete(key);
    };
    tx.oncomplete = () => resolve();
    tx.onabort = () => {
      if (mismatch) reject(vaultChangedError());
      else reject(tx.error || req.error || new Error("Could not remove the wallet"));
    };
  });
}

const WASM_SHA256_PLACEHOLDER = "__WASM_SHA256__";
const REQUIRED_WASM_EXPORTS = [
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
  "wasm_private_address",
  "wasm_private_import_note",
  "wasm_private_sync_wal",
  "wasm_private_balance",
  "wasm_private_notes_seal",
  "wasm_private_notes_open",
];

function ctHexEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

async function verifyWasmIntegrity(bytes, expectedHex) {
  if (!expectedHex || expectedHex === WASM_SHA256_PLACEHOLDER) {
    return;
  }
  const normalized = expectedHex.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(normalized)) {
    throw new Error("Invalid pinned WASM SHA-256 digest metadata");
  }
  const hashBuf = await crypto.subtle.digest("SHA-256", bytes);
  const actualHex = Array.from(new Uint8Array(hashBuf), (b) =>
    b.toString(16).padStart(2, "0")
  ).join("");
  if (!ctHexEqual(actualHex, normalized)) {
    throw new Error(
      `WASM binary integrity mismatch: refusing to instantiate untrusted module`
    );
  }
}

function readPinnedWasmSha256() {
  if (typeof document === "undefined") return null;
  const meta = document.querySelector('meta[name="mastercoin-wasm-sha256"]');
  return meta ? meta.getAttribute("content") : null;
}

class MastercoinWasm {
  constructor(instance) {
    const exportsObj = instance && instance.exports;
    if (!exportsObj) {
      throw new Error("Invalid WebAssembly instance: missing exports");
    }
    for (const name of REQUIRED_WASM_EXPORTS) {
      if (!(name in exportsObj)) {
        throw new Error(`Invalid mastercoin_wasm module: missing export '${name}'`);
      }
    }
    this.e = exportsObj;
  }

  static async load(url = "./mastercoin_wasm.wasm", expectedSha256 = readPinnedWasmSha256()) {
    const resp = await fetch(url);
    if (!resp.ok) throw new Error(`Failed to fetch ${url}: ${resp.status}`);
    const bytes = await resp.arrayBuffer();
    await verifyWasmIntegrity(bytes, expectedSha256);
    const { instance } = await WebAssembly.instantiate(bytes, {});
    return new MastercoinWasm(instance);
  }

  _readAndFree(ptr) {
    if (!Number.isInteger(ptr) || ptr <= 0) {
      throw new Error("WASM returned null pointer");
    }
    let end = ptr;
    try {
      const mem = new Uint8Array(this.e.memory.buffer);
      if (ptr >= mem.length) {
        throw new Error("WASM string pointer out of bounds");
      }
      while (end < mem.length && mem[end] !== 0) end++;
      if (end >= mem.length) {
        throw new Error("Unterminated string in WASM linear memory");
      }
      const text = decoder.decode(mem.subarray(ptr, end));
      const parsed = JSON.parse(text);
      if (!parsed.ok) throw new Error(parsed.error || "WASM call failed");
      return parsed;
    } finally {
      // Do NOT zero the buffer here: `wasm_free_string` reconstructs the
      // allocation from its registry-recorded length and zeroizes it in
      // Rust. Zeroing from JS first used to shrink the strlen the free
      // path relied on to 0 and panic the allocator (unreachable abort).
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
    if (!Number.isInteger(ptr) || ptr <= 0) {
      encoded.fill(0);
      throw new Error("WASM allocation failed");
    }
    try {
      const mem = new Uint8Array(this.e.memory.buffer);
      if (ptr + total > mem.length) {
        throw new Error("WASM allocation exceeds linear memory bounds");
      }
      mem.set(encoded, ptr);
      mem[ptr + encoded.length] = 0;
      return this._readAndFree(fn(ptr));
    } finally {
      encoded.fill(0);
      const memNow = new Uint8Array(this.e.memory.buffer);
      if (ptr + total <= memNow.length) {
        memNow.fill(0, ptr, ptr + total);
      }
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
  privateAddress(handle, network = "signet") {
    return this._callStr(this.e.wasm_private_address.bind(null, handle), network);
  }
  privateImportNote(handle, packet) {
    return this._callStr(this.e.wasm_private_import_note, JSON.stringify({ handle, packet }));
  }
  privateSyncWal(handle, walHex) {
    return this._callStr(this.e.wasm_private_sync_wal, JSON.stringify({ handle, wal_hex: walHex }));
  }
  privateBalance(handle) { return this._readAndFree(this.e.wasm_private_balance(handle)); }
  privateNotesSeal(handle) {
    return this._callStr(
      this.e.wasm_private_notes_seal,
      JSON.stringify({ handle, salt_hex: randomHex(16) })
    );
  }
  signetBuildSend(params) { const err = requireSignetSendSupport(this); if (err) throw new Error(err); return this._callStr(this.e.wasm_signet_build_send, JSON.stringify(params)); }
  signetSignSend(params) { const err = requireSignetSendSupport(this); if (err) throw new Error(err); return this._callStr(this.e.wasm_signet_sign_send, JSON.stringify(params)); }
  signetWalletAddresses(handle, network = "signet") { const err = requireSignetSendSupport(this); if (err) throw new Error(err); return this._callStr(this.e.wasm_signet_wallet_addresses, JSON.stringify({ handle, network })); }
  privateNotesOpen(handle, notesBase64) {
    return this._callStr(
      this.e.wasm_private_notes_open,
      JSON.stringify({ handle, notes_base64: notesBase64 })
    );
  }
}

const $ = (id) => document.getElementById(id);

// --- Signet-only experimental send (Mastercoin home-services demo) ---
// No broadcast endpoint exists on the public Signet API (read-only; POST
// returns 405 except the faucet /claim), so the UI never auto-broadcasts:
// it shows the signed hex with a copy button instead.
export function isMainnetAddress(addr) {
  const a = String(addr || "").trim();
  return a.startsWith("1") || a.startsWith("3") || a.toLowerCase().startsWith("bc1");
}
const MAX_SAFE_BIG = BigInt(Number.MAX_SAFE_INTEGER);
export function parseSafeInteger(raw, label) {
  const text = String(raw ?? "").trim();
  if (!/^\d+$/.test(text)) throw new Error(`${label} must be a non-negative integer.`);
  const value = BigInt(text);
  if (value > MAX_SAFE_BIG) throw new Error(`${label} exceeds the exact integer range (max ${Number.MAX_SAFE_INTEGER}); refused to avoid precision loss.`);
  return Number(value);
}
function safeIntOk(v) {
  if (typeof v === "number") return Number.isSafeInteger(v);
  if (typeof v === "string" && /^\d+$/.test(v.trim())) return BigInt(v.trim()) <= MAX_SAFE_BIG;
  return false;
}
export function validateSignetSendInput(v) {
  if (!v || (v.network !== "signet" && v.network !== "regtest")) return "Sending is Signet-only and experimental: network must be signet or regtest.";
  if (isMainnetAddress(v.to)) return "Mainnet addresses are refused: Signet-only, no real funds.";
  if (!v.to) return "Enter a recipient address.";
  const changeAddress = v.change_address ?? v.change;
  if (!changeAddress) return "Enter a change address.";
  if (isMainnetAddress(changeAddress)) return "Mainnet change addresses are refused: Signet-only, no real funds.";
  for (const [val, label] of [[v.amount_sats, "amount_sats"], [v.amount, "amount"], [v.property_id, "property_id"], [v.fee_rate_sat_vb, "fee_rate_sat_vb"], [v.handle, "handle"]]) {
    if (val !== undefined && val !== null && val !== "" && !safeIntOk(val)) return `${label} exceeds the exact integer range; refused to avoid precision loss.`;
  }
  if (v.kind === "btc" && !(Number(v.amount_sats) > 0)) return "Enter an amount in sats.";
  if (v.kind === "omni-simple-send" && !(Number(v.property_id) >= 1 && Number(v.amount) > 0)) return "Enter a property ID and amount.";
  if (!(Number(v.fee_rate_sat_vb) >= 1)) return "Fee rate must be at least 1 sat/vB.";
  if (!Array.isArray(v.utxos) || v.utxos.length === 0) return "Add at least one UTXO (txid, vout, value_sats, script_pubkey).";
  return null;
}
export function requireSignetSendSupport(wasmLike) {
  const e = wasmLike && (wasmLike.e || wasmLike.exports || wasmLike);
  if (!e || typeof e.wasm_signet_build_send !== "function" || typeof e.wasm_signet_sign_send !== "function" || typeof e.wasm_signet_wallet_addresses !== "function") {
    return "This wallet build is out of date: the Signet send feature is missing from the loaded WASM. Reload the page to fetch the current build, and do not use a saved or copied older copy.";
  }
  return null;
}
export function signetParamsFingerprint(params) {
  if (params === null || typeof params !== "object") return JSON.stringify(params);
  if (Array.isArray(params)) return `[${params.map(signetParamsFingerprint).join(",")}]`;
  return `{${Object.keys(params).sort().map((k) => `${JSON.stringify(k)}:${signetParamsFingerprint(params[k])}`).join(",")}}`;
}
export function reviewedSignetParamsMatch(reviewed, current) {
  if (!reviewed || !current) return false;
  return signetParamsFingerprint(reviewed) === signetParamsFingerprint(current);
}
export function parseUtxosJson(text) {
  const parsed = JSON.parse(text);
  if (!Array.isArray(parsed)) throw new Error("UTXOs must be a JSON array.");
  return parsed;
}
let wasm = null;
let session = null;
let nextSubIdx = 1;
let shownVault = null;
let vaultWriteInFlight = false;

const WALLET_ALREADY_SAVED =
  "A wallet is already saved in this browser. Open it, or remove it first.";

function showOpenSavedWallet() {
  const tab = $("tab-unlock");
  if (tab) tab.classList.remove("hidden");
}

// Service-worker update safety (see boot()): activating a new worker
// reloads the page, and pagehide scrubs the DOM and locks the vault, so
// an update must never be applied over an unlocked session or over the
// shown-once 24-word backup phrase, and never on a first visit (where
// controllerchange only means the very first worker took control).
export function swUpdateDecision({
  hadController,
  sessionActive,
  backupVisible,
  alreadyReloading = false,
} = {}) {
  if (alreadyReloading || !hadController) return "ignore";
  if (sessionActive || backupVisible) return "defer";
  return "apply";
}

let pendingUpdateWorker = null; // installed worker awaiting activation
let pendingUpdateReload = false; // new worker already controls; reload deferred
let swReloading = false;
let swHadController = false;

function backupPhraseVisible() {
  if (typeof document === "undefined") return false;
  const view = document.getElementById("view-backup");
  if (view) return !view.classList.contains("hidden");
  const box = document.getElementById("backup-box");
  return !!(box && !box.classList.contains("hidden"));
}

function currentSwDecision() {
  return swUpdateDecision({
    hadController: swHadController,
    sessionActive: session !== null,
    backupVisible: backupPhraseVisible(),
    alreadyReloading: swReloading,
  });
}

// Applies a deferred update once it is safe. Called when a waiting
// worker appears and again after the user locks, dismisses the backup
// phrase, or wipes the vault.
function maybeApplyPendingSwUpdate() {
  if (!pendingUpdateWorker && !pendingUpdateReload) return;
  const decision = currentSwDecision();
  if (decision === "ignore") {
    pendingUpdateWorker = null;
    pendingUpdateReload = false;
    return;
  }
  if (decision === "defer") {
    showBanner(
      "A wallet update is ready. It will apply when you lock the vault, so your session and recovery phrase are not disturbed."
    );
    return;
  }
  if (pendingUpdateReload) {
    swReloading = true;
    location.reload();
    return;
  }
  const worker = pendingUpdateWorker;
  pendingUpdateWorker = null;
  worker.postMessage({ type: "SKIP_WAITING" });
  // The controllerchange handler in boot() performs the reload.
}

function noteWaitingSwUpdate(worker) {
  if (!worker) return;
  pendingUpdateWorker = worker;
  maybeApplyPendingSwUpdate();
}

function showBanner(msg, isErr = false) {
  const b = $("banner");
  b.textContent = msg;
  b.classList.toggle("error", isErr);
  b.classList.remove("hidden");
}

function setHidden(id, hidden) {
  const el = $(id);
  if (el) el.classList.toggle("hidden", hidden);
}

function showAppError(title, copy) {
  setHidden("view-loading", true);
  setHidden("view-locked", true);
  setHidden("view-unlocked", true);
  setHidden("view-backup", true);
  setHidden("view-about", true);
  setHidden("view-dev", true);
  setHidden("view-error", false);
  if ($("error-title")) $("error-title").textContent = title;
  if ($("error-copy")) $("error-copy").textContent = copy;
}

function showWalletShell() {
  setHidden("app-wallet", false);
  setHidden("view-about", true);
  setHidden("view-dev", true);
}

function showDocView(id) {
  setHidden("app-wallet", true);
  setHidden("view-about", id !== "view-about");
  setHidden("view-dev", id !== "view-dev");
}

const MSC_DECIMALS = 8;
const PAYMENT_RAIL_ORDER = ["btc", "xmr", "arb-usdt", "sol"];

export function wholeUnitsToAtomic(raw, decimals = MSC_DECIMALS) {
  if (typeof raw !== "string") {
    throw new Error("Amount must be a decimal string");
  }
  const text = raw.trim();
  if (!/^(?:(?:0|[1-9]\d*)(?:\.\d+)?|\.\d+)$/.test(text)) {
    throw new Error("Enter an amount in whole units, such as 1 or 1.5");
  }
  const [whole, frac = ""] = text.startsWith(".") ? ["0", text.slice(1)] : text.split(".");
  if (frac.length > decimals) {
    throw new Error(`Amount cannot have more than ${decimals} decimal places`);
  }
  const digits = `${whole}${frac.padEnd(decimals, "0")}`.replace(/^0+(?=\d)/, "");
  if (digits === "0") {
    throw new Error("Amount must be greater than zero");
  }
  if (!Number.isSafeInteger(Number(digits))) {
    throw new Error("Amount is too large");
  }
  return digits;
}

export function paymentRailsCsv(selected) {
  const set = new Set(selected);
  const rails = PAYMENT_RAIL_ORDER.filter((rail) => set.has(rail)).join(",");
  if (!rails) {
    throw new Error("Choose at least one payment method");
  }
  return rails;
}

function clearPaymentLink() {
  const out = $("uri-output");
  if (!out) return;
  out.textContent = "";
  out.classList.add("hidden");
}

function groupAddress(addr) {
  if (typeof addr !== "string" || !addr) return "—";
  return addr.replace(/(.{8})/g, "$1 ").trim();
}

function shortenAddress(addr) {
  if (typeof addr !== "string" || addr.length < 28) return addr || "—";
  return `${addr.slice(0, 14)}…${addr.slice(-10)}`;
}

let addressExpanded = false;

function formatAtomicMsc(atomic) {
  const n = BigInt(atomic);
  const whole = n / 100000000n;
  const frac = (n % 100000000n).toString().padStart(8, "0");
  return `${whole.toString()}.${frac}`;
}

function renderPrivateBalance(balance) {
  const status = $("private-balance-status");
  const list = $("private-balance-list");
  if (!status || !list) return;
  list.replaceChildren();
  if (!balance) {
    status.textContent = "Unlock the wallet to see imported notes.";
    return;
  }
  if (!balance.wal_checked) {
    status.textContent = "These amounts come only from the note packets you imported. Spent status has not been checked against a WAL file.";
    status.className = "quiet-note balance-notes-only";
  } else {
    status.textContent = "Spent status was checked against the private-pool WAL file you imported. This page did not fetch chain data.";
    status.className = "quiet-note balance-imported-wal";
  }
  const assets = Array.isArray(balance.assets) ? balance.assets : [];
  if (assets.length === 0) {
    const empty = document.createElement("p");
    empty.className = "quiet-note";
    empty.textContent = "No unspent private notes imported yet.";
    list.append(empty);
    return;
  }
  for (const row of assets) {
    const el = document.createElement("div");
    el.className = "balance-row";
    const name = document.createElement("span");
    name.textContent = row.asset === 1 ? "MSC" : row.name || `property ${row.asset}`;
    const amt = document.createElement("strong");
    const source = balance.wal_checked
      ? "checked against your imported WAL"
      : "from imported notes only";
    amt.textContent = `${formatAtomicMsc(row.unspent_atomic)} (${source})`;
    el.append(name, amt);
    list.append(el);
  }
}

const NOTES_LOAD_FAILED =
  "Saved private notes could not be loaded. They were left unchanged. Reload the wallet before importing notes or a WAL file.";

function requireSavedNotesWritable() {
  if (session && session.notesLoadFailed) {
    throw new Error(NOTES_LOAD_FAILED);
  }
}

async function persistPrivateNotes() {
  if (!session || !wasm) return;
  requireSavedNotesWritable();
  const sealed = wasm.privateNotesSeal(session.handle);
  await idbPut(NOTES_KEY, sealed.notes_base64);
}

async function loadPrivateNotes() {
  if (!session || !wasm) return;
  session.notesLoadFailed = false;
  const saved = await idbGet(NOTES_KEY);
  if (typeof saved === "string" && saved.length > 0) {
    try {
      wasm.privateNotesOpen(session.handle, saved);
    } catch (_) {
      session.notesLoadFailed = true;
      throw new Error(NOTES_LOAD_FAILED);
    }
  }
}

async function refreshPrivateView() {
  if (!session || !wasm) {
    renderPrivateBalance(null);
    return;
  }
  const addr = wasm.privateAddress(session.handle, "signet");
  session.smsc1 = addr.address;
  $("primary-addr").value = addr.address;
  renderHomeAddress(addr.address);
  if ($("proto-addr")) $("proto-addr").textContent = groupAddress(session.address);
  await loadPrivateNotes();
  renderPrivateBalance(wasm.privateBalance(session.handle));
}

function readFileText(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result || ""));
    reader.onerror = () => reject(reader.error || new Error("Could not read file"));
    reader.readAsText(file);
  });
}

function readFileHex(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const bytes = new Uint8Array(reader.result);
      resolve(Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join(""));
    };
    reader.onerror = () => reject(reader.error || new Error("Could not read file"));
    reader.readAsArrayBuffer(file);
  });
}

function renderHomeAddress(addr) {
  const el = $("home-addr");
  const toggle = $("btn-toggle-addr");
  if (!el) return;
  if (!addr) {
    el.textContent = "—";
    el.classList.remove("expanded");
    if (toggle) toggle.textContent = "Show full address";
    return;
  }
  if (addressExpanded) {
    el.textContent = groupAddress(addr);
    el.classList.add("expanded");
    if (toggle) toggle.textContent = "Hide full address";
  } else {
    el.textContent = shortenAddress(addr);
    el.classList.remove("expanded");
    if (toggle) toggle.textContent = "Show full address";
  }
}

function markCopied(btn) {
  if (!btn) return;
  const original = btn.dataset.label || btn.textContent;
  btn.dataset.label = original;
  btn.textContent = "Copied";
  btn.classList.add("copied");
  setTimeout(() => {
    btn.textContent = btn.dataset.label || "Copy address";
    btn.classList.remove("copied");
  }, 1400);
}

function hideBanner() {
  const b = $("banner");
  if (!b) return;
  b.textContent = "";
  b.classList.add("hidden");
  b.classList.remove("error");
}

function showWelcome() {
  setHidden("step-welcome", false);
  setHidden("form-create", true);
  setHidden("form-unlock", true);
  setHidden("form-restore", true);
  setHidden("form-remove-saved", true);
}

function showAuthForm(target) {
  setHidden("step-welcome", true);
  ["create", "unlock", "restore", "remove-saved"].forEach((id) => {
    setHidden(`form-${id}`, id !== target);
  });
}

export function showBackupStep(sess, mnemonicOnce) {
  if (sess) {
    delete sess.mnemonic;
    delete sess.recovery_code;
  }
  session = sess;
  setHidden("view-locked", true);
  setHidden("view-unlocked", true);
  setHidden("view-backup", false);
  const backupBox = $("backup-box");
  if (backupBox) backupBox.classList.remove("hidden");
  $("backup-mnemonic").textContent = mnemonicOnce || "";
  if ($("btn-lock")) $("btn-lock").hidden = true;
}

function showPanel(name) {
  document.querySelectorAll("[data-panel]").forEach((panel) => {
    panel.classList.toggle("hidden", panel.dataset.panel !== name);
  });
  document.querySelectorAll("[data-nav]").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.nav === name);
  });
}

function showAbout(open) {
  if (open) showDocView("view-about");
  else showWalletShell();
}

function applyTheme(theme) {
  if (theme === "light" || theme === "dark") {
    document.documentElement.setAttribute("data-theme", theme);
  } else {
    document.documentElement.removeAttribute("data-theme");
  }
}

function currentTheme() {
  const forced = document.documentElement.getAttribute("data-theme");
  if (forced === "light" || forced === "dark") return forced;
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

let signetReviewParams = null;
const SIGNET_SEND_INPUT_IDS = ["send-kind", "send-to", "send-change", "send-amount", "send-property", "send-fee-rate", "send-utxos"];
function invalidateSignetReview() {
  signetReviewParams = null;
  const confirm = $("btn-send-confirm");
  if (confirm) confirm.classList.add("hidden");
  const signedBox = $("send-signed-box");
  if (signedBox) signedBox.classList.add("hidden");
  const signedHex = $("send-signed-hex");
  if (signedHex) signedHex.textContent = "";
}
function collectSignetSendParams() {
  if (!session) throw new Error("Unlock the wallet first.");
  const kind = $("send-kind").value;
  const params = {
    network: "signet", kind, handle: session.handle,
    to: $("send-to").value.trim(),
    change_address: $("send-change").value.trim(),
    fee_rate_sat_vb: parseSafeInteger($("send-fee-rate").value, "fee_rate_sat_vb"),
    utxos: parseUtxosJson($("send-utxos").value),
  };
  if (kind === "btc") params.amount_sats = parseSafeInteger($("send-amount").value, "amount_sats");
  else { params.property_id = parseSafeInteger($("send-property").value, "property_id"); params.amount = parseSafeInteger($("send-amount").value, "amount"); }
  return params;
}
export function renderSignetWalletAddresses() {
  const p2pkh = $("send-addr-p2pkh");
  if (!p2pkh || !wasm || !session) return;
  try {
    const a = wasm.signetWalletAddresses(session.handle, "signet");
    if ($("send-addr-p2pkh")) $("send-addr-p2pkh").textContent = a.receive.p2pkh.address;
    if ($("send-addr-p2wpkh")) $("send-addr-p2wpkh").textContent = a.receive.p2wpkh.address;
    if ($("send-addr-change")) $("send-addr-change").textContent = a.change.p2pkh.address;
    if ($("send-addr-spk")) $("send-addr-spk").textContent = a.receive.p2wpkh.script_pubkey;
    const faucetLink = $("link-send-faucet");
    if (faucetLink) faucetLink.href = "https://faucet.mastercoin.org/?address=" + encodeURIComponent(a.receive.p2wpkh.address);
    const verLink = $("link-send-verifier");
    if (verLink) verLink.href = "https://signet.mastercoin.org/?q=" + encodeURIComponent(a.receive.p2wpkh.address);
    const changeInput = $("send-change");
    if (changeInput && !changeInput.value.trim()) changeInput.value = a.change.p2pkh.address;
  } catch (e) {
    if ($("send-addr-p2pkh")) $("send-addr-p2pkh").textContent = e.message;
  }
}
function wireSignetSend() {
  const reviewBtn = $("btn-send-review");
  if (!reviewBtn) return;
  for (const id of SIGNET_SEND_INPUT_IDS) {
    const el = $(id);
    if (el) {
      el.addEventListener("input", invalidateSignetReview);
      el.addEventListener("change", invalidateSignetReview);
    }
  }
  reviewBtn.addEventListener("click", () => {
    invalidateSignetReview();
    try {
      if (!wasm) throw new Error("Wallet engine is still loading.");
      const supportErr = requireSignetSendSupport(wasm);
      if (supportErr) throw new Error(supportErr);
      const params = collectSignetSendParams();
      const err = validateSignetSendInput(params);
      if (err) throw new Error(err);
      const built = wasm.signetBuildSend(params);
      signetReviewParams = params;
      $("send-review").textContent = `${built.summary}\nFee: ${built.fee_sats} sats · Change: ${built.change_sats} sats\nUnsigned: ${built.unsigned_tx_hex}`;
      $("send-review-box").classList.remove("hidden");
      $("btn-send-confirm").classList.remove("hidden");
    } catch (e) { invalidateSignetReview(); $("send-review").textContent = e.message; $("send-review-box").classList.remove("hidden"); }
  });
  $("btn-send-confirm").addEventListener("click", () => {
    try {
      if (!signetReviewParams) throw new Error("Review the send first.");
      if (!wasm || !session) throw new Error("Unlock the wallet first.");
      let current;
      try { current = collectSignetSendParams(); } catch (_) { invalidateSignetReview(); throw new Error("Send inputs changed since review. Review the send again."); }
      if (!reviewedSignetParamsMatch(signetReviewParams, current)) { invalidateSignetReview(); throw new Error("Send inputs changed since review. Review the send again."); }
      const signed = wasm.signetSignSend(signetReviewParams);
      $("send-signed-hex").textContent = signed.signed_tx_hex;
      $("send-signed-box").classList.remove("hidden");
      $("send-broadcast-note").textContent = "No Signet broadcast endpoint exists (the public Signet API is read-only), and this page never auto-broadcasts. Copy the signed hex and broadcast it with your own Signet node (sendrawtransaction). Experimental Signet only — not audited, no real funds.";
    } catch (e) { $("send-review").textContent = e.message; $("send-review-box").classList.remove("hidden"); }
  });
  $("btn-send-copy").addEventListener("click", async () => {
    try { await navigator.clipboard.writeText($("send-signed-hex").textContent); } catch (_) {}
  });
}

function wireChrome() {
  wireSignetSend();
  const themeBtn = $("btn-theme");
  if (themeBtn) {
    themeBtn.addEventListener("click", () => {
      const next = currentTheme() === "dark" ? "light" : "dark";
      applyTheme(next);
      themeBtn.setAttribute("aria-label", next === "dark" ? "Switch to light theme" : "Switch to dark theme");
    });
  }
  const aboutBtn = $("btn-about");
  if (aboutBtn) aboutBtn.addEventListener("click", () => showAbout(true));
  const closeAbout = $("btn-close-about");
  if (closeAbout) closeAbout.addEventListener("click", () => showAbout(false));
  const devBtn = $("btn-dev");
  if (devBtn) devBtn.addEventListener("click", () => showDocView("view-dev"));
  const closeDev = $("btn-close-dev");
  if (closeDev) closeDev.addEventListener("click", () => showWalletShell());
  document.querySelectorAll("[data-nav]").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (!session) return;
      showWalletShell();
      setHidden("view-unlocked", false);
      showPanel(btn.dataset.nav);
    });
  });
  document.querySelectorAll("[data-back-welcome]").forEach((btn) => {
    btn.addEventListener("click", () => showWelcome());
  });
  document.querySelectorAll("[data-back-unlock]").forEach((btn) => {
    btn.addEventListener("click", () => showAuthForm("unlock"));
  });
}

export function scrubSessionSecrets() {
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
  $("view-backup").classList.add("hidden");
  $("view-unlocked").classList.remove("hidden");
  showWalletShell();
  $("vault-fp").textContent = sess.seed_fingerprint;
  $("primary-addr").value = sess.smsc1 || "";
  addressExpanded = false;
  renderHomeAddress(sess.smsc1 || "");
  if ($("proto-addr")) $("proto-addr").textContent = groupAddress(sess.address);
  refreshPrivateView().catch((e) => showBanner(e.message, true));
  $("subaddr-list").replaceChildren();
  if ($("subaddr-empty")) $("subaddr-empty").classList.remove("hidden");
  $("uri-output").textContent = "";
  $("uri-output").classList.add("hidden");
  $("backup-mnemonic").textContent = "";
  if ($("btn-lock")) $("btn-lock").hidden = false;
  showPanel("home");
  if (mnemonicOnce) {
    showBackupStep(sess, mnemonicOnce);
  }
  renderSignetWalletAddresses();
  refreshEstimate();
}

function scrubUnlockedDomAndLock() {
  if (session && wasm) {
    try {
      wasm.lockWallet(session.handle);
    } catch (_) {}
  }
  scrubSessionSecrets();
  invalidateSignetReview();
  for (const id of SIGNET_SEND_INPUT_IDS) { const el = $(id); if (el) el.value = id === "send-kind" ? "btc" : ""; }
  for (const id of ["send-addr-p2pkh", "send-addr-p2wpkh", "send-addr-change", "send-addr-spk"]) { const el = $(id); if (el) el.textContent = "—"; }
  const fl = $("link-send-faucet"); if (fl) fl.href = "https://faucet.mastercoin.org/";
  const vl = $("link-send-verifier"); if (vl) vl.href = "https://signet.mastercoin.org/";
  const srb = $("send-review-box"); if (srb) srb.classList.add("hidden");
  const sr = $("send-review"); if (sr) sr.textContent = "";
  const sh = $("send-signed-hex"); if (sh) sh.textContent = "";
  session = null;
  nextSubIdx = 1;
  $("backup-mnemonic").textContent = "";
  setHidden("view-backup", true);
  $("primary-addr").value = "";
  addressExpanded = false;
  renderHomeAddress("");
  if ($("proto-addr")) $("proto-addr").textContent = "—";
  renderPrivateBalance(null);
  if ($("note-packet-file")) $("note-packet-file").value = "";
  if ($("wal-sync-file")) $("wal-sync-file").value = "";
  if ($("btn-lock")) $("btn-lock").hidden = true;
  $("subaddr-list").replaceChildren();
  if ($("subaddr-empty")) $("subaddr-empty").classList.remove("hidden");
  $("uri-output").textContent = "";
  $("uri-output").classList.add("hidden");
  $("vault-fp").textContent = "—";
  clearCommercePanel();
  window.dispatchEvent(new Event("mastercoin-wallet-locked"));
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
    const lines = [
      `Fee estimate: ${est.estimated_fee_sats} sats`,
      est.quantum_safe ? "Quantum-safe: yes" : "Quantum-safe: no",
    ];
    if (est.blocked_by_quantum_guard) lines.push("Blocked because a quantum-safe path is required.");
    if (est.privacy_downgrade_warning) lines.push("This option is less private.");
    $("send-estimate").textContent = lines.join("\n");
  } catch (e) {
    $("send-estimate").textContent = String(e);
  }
}

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function isAllZero(bytes) {
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] !== 0) return false;
  }
  return true;
}

function unwrapOmniAnydataScript(scriptBytes) {
  if (scriptBytes.length > 83) {
    return { ok: false, error: `OP_RETURN script length ${scriptBytes.length} exceeds 83-byte MAX_OP_RETURN_RELAY` };
  }
  if (scriptBytes.length < 2 || scriptBytes[0] !== 0x6a) {
    return { ok: false, error: "scriptPubKey must start with OP_RETURN (0x6a)" };
  }
  const op = scriptBytes[1];
  let pushLen = 0;
  let offset = 0;
  if (op >= 1 && op <= 75) {
    pushLen = op;
    offset = 2;
  } else if (op === 0x4c) {
    if (scriptBytes.length < 3) {
      return { ok: false, error: "Truncated OP_PUSHDATA1 in OP_RETURN" };
    }
    pushLen = scriptBytes[2];
    if (pushLen <= 75) {
      return { ok: false, error: "Non-minimal OP_PUSHDATA1 encoding" };
    }
    offset = 3;
  } else {
    return { ok: false, error: `Unsupported OP_RETURN push opcode 0x${op.toString(16)}` };
  }
  if (offset + pushLen !== scriptBytes.length) {
    return { ok: false, error: "OP_RETURN push length mismatch" };
  }
  const pushed = scriptBytes.subarray(offset);
  // "omni" (0x6f 0x6d 0x6e 0x69) + ver=0 (0x00 0x00) + type=200 (0x00 0xc8)
  if (
    pushed.length < 8 ||
    pushed[0] !== 0x6f ||
    pushed[1] !== 0x6d ||
    pushed[2] !== 0x6e ||
    pushed[3] !== 0x69
  ) {
    return { ok: false, error: "OP_RETURN push missing 'omni' Class C prefix" };
  }
  if (pushed[4] !== 0x00 || pushed[5] !== 0x00 || pushed[6] !== 0x00 || pushed[7] !== 0xc8) {
    return { ok: false, error: "Expected Omni AnyData header (ver=0, type=200)" };
  }
  return { ok: true, body: pushed.subarray(8) };
}

export function verifyL1AnchorHex(rawHex) {
  if (typeof rawHex !== "string" || rawHex.includes("\0")) {
    return { ok: false, error: "payload_hex must be a non-empty hex string without NUL bytes" };
  }
  const clean = rawHex.trim().toLowerCase().replace(/^0x/, "");
  if (clean.length === 0 || clean.length > 512 || clean.length % 2 !== 0 || !/^[0-9a-f]+$/.test(clean)) {
    return { ok: false, error: "payload_hex must be valid even-length hex <= 256 bytes" };
  }
  let bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  let unwrappedClassC = false;
  if (bytes.length >= 10 && bytes[0] === 0x6a) {
    const unwrapped = unwrapOmniAnydataScript(bytes);
    if (!unwrapped.ok) return unwrapped;
    bytes = unwrapped.body;
    unwrappedClassC = true;
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

  // 1. MCPP1 (76 bytes): Mastercoin Private Perps L1 Solvency Checkpoint
  if (bytes.length === 76 && bytes[0] === 0x4d && bytes[1] === 0x43 && bytes[2] === 0x50 && bytes[3] === 0x50 && bytes[4] === 0x31) {
    if (bytes[5] !== 1) return { ok: false, error: `Unsupported MCPP1 version ${bytes[5]}` };
    const epoch = view.getBigUint64(6, false);
    const stateRoot = bytes.subarray(14, 46);
    const markPrice = view.getBigUint64(46, false);
    const vaultReserves = view.getBigUint64(54, false);
    const insuranceFund = view.getBigUint64(62, false);
    const accountCount = view.getUint32(70, false);
    const protocolFeeBps = view.getUint16(74, false);
    if (epoch === 0n) return { ok: false, error: "MCPP1 epoch must be >= 1" };
    if (isAllZero(stateRoot)) return { ok: false, error: "MCPP1 state_root must be non-zero" };
    if (markPrice === 0n) return { ok: false, error: "MCPP1 mark_price must be > 0" };
    if (protocolFeeBps !== 0) {
      return { ok: false, error: `MCPP1 zero-tollman violation: protocol_fee_bps=${protocolFeeBps} != 0` };
    }
    if (insuranceFund > vaultReserves) {
      return { ok: false, error: "MCPP1 insurance_fund exceeds vault_reserves" };
    }
    return {
      ok: true,
      result: {
        kind: "MCPP1",
        version: 1,
        unwrapped_class_c: unwrappedClassC,
        epoch: epoch.toString(10),
        state_root_hex: bytesToHex(stateRoot),
        mark_price: markPrice.toString(10),
        vault_reserves_atomic: vaultReserves.toString(10),
        insurance_fund_atomic: insuranceFund.toString(10),
        account_count: accountCount,
        protocol_fee_bps: 0,
      },
    };
  }

  // 2. MCPR1 (72 bytes): Mastercoin Issuer Proof-of-Reserve Anchor
  if (bytes.length === 72 && bytes[0] === 0x4d && bytes[1] === 0x43 && bytes[2] === 0x50 && bytes[3] === 0x52 && bytes[4] === 0x31) {
    if (bytes[5] !== 1) return { ok: false, error: `Unsupported MCPR1 version ${bytes[5]}` };
    const propertyId = view.getUint32(6, false);
    const epoch = view.getBigUint64(10, false);
    const l1Circulating = view.getBigUint64(18, false);
    const offchainReserves = view.getBigUint64(26, false);
    let expiryUnix = 0n;
    for (let i = 34; i < 40; i++) {
      expiryUnix = (expiryUnix << 8n) | BigInt(bytes[i]);
    }
    const digest = bytes.subarray(40, 72);
    if (propertyId === 0) return { ok: false, error: "MCPR1 property_id must be >= 1" };
    if (epoch === 0n) return { ok: false, error: "MCPR1 epoch must be >= 1" };
    if (offchainReserves < l1Circulating) {
      return { ok: false, error: "MCPR1 under-collateralized: offchain_reserves < l1_circulating" };
    }
    if (expiryUnix === 0n) return { ok: false, error: "MCPR1 expiry_unix must be >= 1" };
    if (isAllZero(digest)) return { ok: false, error: "MCPR1 attestation_digest must be non-zero" };
    return {
      ok: true,
      result: {
        kind: "MCPR1",
        version: 1,
        unwrapped_class_c: unwrappedClassC,
        property_id: propertyId,
        epoch: epoch.toString(10),
        l1_circulating_atomic: l1Circulating.toString(10),
        offchain_reserves_atomic: offchainReserves.toString(10),
        reserve_surplus_atomic: (offchainReserves - l1Circulating).toString(10),
        expiry_unix: expiryUnix.toString(10),
        attestation_digest_hex: bytesToHex(digest),
      },
    };
  }

  // 3. DCAN (65 bytes): Ductor RFC 9162 Bitcoin L1 Witness Anchor
  if (bytes.length === 65 && bytes[0] === 0x44 && bytes[1] === 0x43 && bytes[2] === 0x41 && bytes[3] === 0x4e) {
    if (bytes[4] !== 1) return { ok: false, error: `Unsupported DCAN version ${bytes[4]}` };
    const epochSeq = view.getBigUint64(5, false);
    const entryCount = view.getUint32(13, false);
    const merkleRoot = bytes.subarray(17, 49);
    const profileDigest = bytes.subarray(49, 65);
    if (epochSeq === 0n) return { ok: false, error: "DCAN epoch_seq must be >= 1" };
    if (entryCount === 0 || entryCount > 50_000) {
      return { ok: false, error: `DCAN entry_count ${entryCount} outside 1..=50000` };
    }
    if (isAllZero(merkleRoot)) return { ok: false, error: "DCAN merkle_root must be non-zero" };
    if (isAllZero(profileDigest)) return { ok: false, error: "DCAN profile_digest must be non-zero" };
    return {
      ok: true,
      result: {
        kind: "DCAN",
        version: 1,
        unwrapped_class_c: unwrappedClassC,
        epoch_seq: epochSeq.toString(10),
        entry_count: entryCount,
        merkle_root_hex: bytesToHex(merkleRoot),
        profile_digest_hex: bytesToHex(profileDigest),
      },
    };
  }

  return { ok: false, error: "Unrecognized or malformed Bitcoin L1 anchor payload (expected MCPP1 76B, MCPR1 72B, or DCAN 65B)" };
}

function wireOfflineAnchorVerifier() {
  const verifyBtn = $("btn-verify-anchor");
  const clearBtn = $("btn-clear-anchor");
  const input = $("anchor-hex-input");
  const output = $("anchor-verify-output");
  if (!verifyBtn || !clearBtn || !input || !output) return;

  verifyBtn.addEventListener("click", () => {
    const res = verifyL1AnchorHex(input.value);
    output.textContent = JSON.stringify(res, null, 2);
    output.classList.remove("hidden");
  });
  clearBtn.addEventListener("click", () => {
    input.value = "";
    output.textContent = "";
    output.classList.add("hidden");
  });
}

let lastInspectedCommerce = null;

function clearCommercePanel() {
  lastInspectedCommerce = null;
  const input = $("commerce-input");
  if (input) input.value = "";
  const result = $("commerce-result");
  if (result) result.classList.add("hidden");
  const badges = $("commerce-badges");
  if (badges) badges.replaceChildren();
  const breakdown = $("commerce-breakdown");
  if (breakdown) breakdown.replaceChildren();
  const summary = $("commerce-summary");
  if (summary) summary.textContent = "";
  const handoff = $("commerce-signet-handoff");
  if (handoff) handoff.classList.add("hidden");
  const loadBtn = $("btn-commerce-load-signet");
  if (loadBtn) loadBtn.classList.add("hidden");
  const note = $("commerce-signet-note");
  if (note) note.textContent = "";
}

function appendCommerceBadge(container, text, variant) {
  const span = document.createElement("span");
  span.className = `risk-badge ${variant}`;
  span.textContent = text;
  container.appendChild(span);
}

function appendCommerceRow(container, label, value, mono = false) {
  const row = document.createElement("div");
  row.className = "commerce-row";
  const k = document.createElement("span");
  k.className = "commerce-row-key";
  k.textContent = label;
  const v = document.createElement("span");
  v.className = mono ? "commerce-row-val mono" : "commerce-row-val";
  v.textContent = value;
  row.appendChild(k);
  row.appendChild(v);
  container.appendChild(row);
}

function renderCommerceResult(res) {
  const resultBox = $("commerce-result");
  const badges = $("commerce-badges");
  const breakdown = $("commerce-breakdown");
  const summary = $("commerce-summary");
  const handoff = $("commerce-signet-handoff");
  const loadBtn = $("btn-commerce-load-signet");
  const note = $("commerce-signet-note");
  if (!resultBox || !badges || !breakdown || !summary) return;

  lastInspectedCommerce = res && res.ok ? res : null;
  badges.replaceChildren();
  breakdown.replaceChildren();
  resultBox.classList.remove("hidden");
  if (handoff) handoff.classList.add("hidden");
  if (loadBtn) loadBtn.classList.add("hidden");
  if (note) note.textContent = "";

  if (!res.ok) {
    appendCommerceBadge(badges, "Rejected (fail-closed)", "warn");
    appendCommerceRow(breakdown, "Error", res.error || "Invalid commerce payload");
    summary.textContent = JSON.stringify(res, null, 2);
    return;
  }

  if (res.kind === "selective_receipt") {
    appendCommerceBadge(badges, "Verified Offline (RFC 9162)", "ok");
    appendCommerceBadge(badges, "Split Conservation Valid", "ok");
    if (res.receiptId) appendCommerceRow(breakdown, "Receipt ID", res.receiptId, true);
    appendCommerceRow(breakdown, "Asset", res.asset);
    appendCommerceRow(
      breakdown,
      "Total amount",
      `${res.totalFormatted} ${res.asset} (${res.totalAtomic} atomic)`,
      true
    );
    appendCommerceRow(
      breakdown,
      "Merkle inclusion",
      `leaf #${res.merkle.leafIndex} of ${res.merkle.treeSize} (${res.merkle.pathLength} siblings)`,
      true
    );
    appendCommerceRow(breakdown, "Merkle root", res.merkle.merkleRootHex, true);
    for (const s of res.splits) {
      appendCommerceRow(
        breakdown,
        `Split: ${s.label}`,
        `${s.amountFormatted} ${res.asset} (${s.amountAtomic} atomic)`,
        true
      );
    }
  } else if (res.kind === "subscription_mandate") {
    const badgeVariant = res.trustClass === TRUST_SIGNED_LINK ? "ok" : "draft";
    appendCommerceBadge(badges, res.trustLabel, badgeVariant);
    appendCommerceBadge(badges, "Protocol fee: 0 bps", "ok");
    appendCommerceRow(breakdown, "Network", res.network);
    appendCommerceRow(breakdown, "Asset", res.asset);
    if (res.merchantLabel) appendCommerceRow(breakdown, "Merchant", res.merchantLabel);
    if (res.merchantAddress) appendCommerceRow(breakdown, "Merchant address", res.merchantAddress, true);
    appendCommerceRow(
      breakdown,
      "Per-cycle cap",
      `${res.perCycleCapFormatted} ${res.asset} (${res.perCycleCapAtomic} atomic)`,
      true
    );
    appendCommerceRow(breakdown, "Max renewals", String(res.maxRenewals), true);
    appendCommerceRow(
      breakdown,
      "Lifetime cap",
      `${res.lifetimeCapFormatted} ${res.asset} (${res.lifetimeCapAtomic} atomic)`,
      true
    );
    appendCommerceRow(
      breakdown,
      "Worst-case total spend",
      `${res.worstCaseSpendFormatted} ${res.asset} (${res.worstCaseSpendAtomic} atomic · ${res.bindingConstraint})`,
      true
    );
  } else {
    const badgeVariant = res.trustClass === TRUST_SIGNED_LINK ? "ok" : "draft";
    appendCommerceBadge(badges, res.trustLabel, badgeVariant);
    appendCommerceBadge(badges, res.kind === "escrow" ? "Escrow Checkout" : "Direct Pay", "ok");
    appendCommerceRow(breakdown, "Network", res.network);
    appendCommerceRow(breakdown, "Asset", res.asset);
    appendCommerceRow(
      breakdown,
      "Amount",
      `${res.amountFormatted} ${res.asset} (${res.amountAtomic} atomic)`,
      true
    );
    if (res.recipient) appendCommerceRow(breakdown, "Recipient", res.recipient, true);
    if (res.merchantPubkey) appendCommerceRow(breakdown, "Merchant pubkey", res.merchantPubkey, true);
    if (res.rails && res.rails.length) appendCommerceRow(breakdown, "Rails", res.rails.join(", "));
    if (res.expiryUnix) appendCommerceRow(breakdown, "Expires (unix)", res.expiryUnix, true);
    if (res.memo) appendCommerceRow(breakdown, "Memo", res.memo);
    if (res.escrow) {
      appendCommerceRow(breakdown, "Arbiter pubkey", res.escrow.arbiterPubkey, true);
      appendCommerceRow(breakdown, "Escrow timeout", `${res.escrow.timeoutBlocks} blocks`, true);
      appendCommerceRow(
        breakdown,
        "Arbiter fee",
        `${res.escrow.arbiterFeeBps} bps (${res.escrow.arbiterFeeFormatted} ${res.asset})`,
        true
      );
      appendCommerceRow(
        breakdown,
        "Net to merchant",
        `${res.escrow.netToMerchantFormatted} ${res.asset} (${res.escrow.netToMerchantAtomic} atomic)`,
        true
      );
    }
    if (res.trustClass === TRUST_UNVERIFIED_DRAFT) {
      appendCommerceBadge(badges, "Unsigned — verify out-of-band", "warn");
    }
    if (handoff && note && loadBtn) {
      const signetPlan = buildSignetSendParamsFromCommerce(res);
      handoff.classList.remove("hidden");
      if (signetPlan.ok) {
        loadBtn.classList.remove("hidden");
        note.textContent =
          "Experimental Signet/regtest only — loads fields into Send for manual 2-step review & local signing (never auto-signs or auto-broadcasts).";
      } else {
        loadBtn.classList.add("hidden");
        note.textContent = signetPlan.error;
      }
    }
  }

  summary.textContent = JSON.stringify(res, null, 2);
}

function wireCommercePanel() {
  const inspectBtn = $("btn-commerce-inspect");
  const clearBtn = $("btn-commerce-clear");
  const loadSignetBtn = $("btn-commerce-load-signet");
  const input = $("commerce-input");
  const netSelect = $("commerce-network");
  if (!inspectBtn || !clearBtn || !input) return;

  inspectBtn.addEventListener("click", () => {
    const activeNetwork = netSelect ? netSelect.value : "signet";
    const res = inspectCommerceInput(input.value, { activeNetwork });
    renderCommerceResult(res);
  });
  clearBtn.addEventListener("click", () => {
    clearCommercePanel();
  });
  if (loadSignetBtn) {
    loadSignetBtn.addEventListener("click", () => {
      const note = $("commerce-signet-note");
      const signetPlan = buildSignetSendParamsFromCommerce(lastInspectedCommerce);
      if (!signetPlan.ok) {
        if (note) note.textContent = signetPlan.error;
        return;
      }
      if (!session) {
        if (note) note.textContent = "Unlock your wallet first to load Signet Send.";
        return;
      }
      const p = signetPlan.sendParams;
      if ($("send-kind")) $("send-kind").value = p.kind;
      if ($("send-to")) $("send-to").value = p.to;
      if (p.kind === "btc") {
        if ($("send-amount")) $("send-amount").value = String(p.amount_sats);
        if ($("send-property")) $("send-property").value = "";
      } else {
        if ($("send-property")) $("send-property").value = String(p.property_id);
        if ($("send-amount")) $("send-amount").value = String(p.amount);
      }
      invalidateSignetReview();
      renderSignetWalletAddresses();
      showPanel("send");
      const banner = signetPlan.isDraft
        ? `UNVERIFIED MERCHANT DRAFT — verify recipient & amount out-of-band before clicking Review.\n${signetPlan.summary}\nAdd your Signet UTXOs and click Review to build the unsigned transaction. This page never auto-signs or auto-broadcasts.`
        : `Signed Commerce Link loaded for manual review.\n${signetPlan.summary}\nAdd your Signet UTXOs and click Review to build the unsigned transaction. This page never auto-signs or auto-broadcasts.`;
      if ($("send-review")) $("send-review").textContent = banner;
      if ($("send-review-box")) $("send-review-box").classList.remove("hidden");
    });
  }

  // Safe read-only `#commerce=` URL hash prefill (never auto-signs or auto-broadcasts).
  if (typeof window !== "undefined" && typeof window.location?.hash === "string") {
    const hash = window.location.hash;
    if (hash.startsWith("#commerce=")) {
      try {
        const decoded = decodeURIComponent(hash.slice("#commerce=".length));
        if (decoded.length > 0 && decoded.length <= 4096) {
          input.value = decoded;
          if (session) {
            showPanel("commerce");
          }
        }
      } catch (_) {
        // Ignore malformed percent-encoding in URL hash.
      }
    }
  }
}

async function boot() {
  wireChrome();
  wireOfflineAnchorVerifier();
  wireCommercePanel();
  if ("serviceWorker" in navigator) {
    // PWA auto-update, session-safe: check for a fresh service worker on
    // load, hourly, and whenever the tab becomes visible again — but a
    // new worker is only ever *activated* (SKIP_WAITING) and the page
    // only ever *reloaded* when swUpdateDecision says "apply": not on a
    // first visit, and never while the vault is unlocked or the
    // shown-once backup phrase is on screen. While it is unsafe the
    // update stays pending and is applied by the lock/dismiss/wipe
    // handlers via maybeApplyPendingSwUpdate(). The periodic
    // reg.update() calls themselves only download a waiting worker, so
    // they are always safe.
    const hadController = Boolean(navigator.serviceWorker.controller);
    swHadController = hadController;
    navigator.serviceWorker.addEventListener("controllerchange", () => {
      const decision = swUpdateDecision({
        hadController,
        sessionActive: session !== null,
        backupVisible: backupPhraseVisible(),
        alreadyReloading: swReloading,
      });
      if (decision === "ignore") return;
      if (decision === "defer") {
        // Another tab activated the update; do not wipe this session.
        pendingUpdateReload = true;
        showBanner(
          "A wallet update is ready. It will apply when you lock the vault, so your session and recovery phrase are not disturbed."
        );
        return;
      }
      swReloading = true;
      location.reload();
    });
    navigator.serviceWorker
      .register("./sw.js", { updateViaCache: "none" })
      .then((reg) => {
        if (reg.waiting) noteWaitingSwUpdate(reg.waiting);
        reg.addEventListener("updatefound", () => {
          const installing = reg.installing;
          if (!installing) return;
          installing.addEventListener("statechange", () => {
            if (installing.state === "installed") {
              noteWaitingSwUpdate(reg.waiting || installing);
            }
          });
        });
        reg.update().catch(() => {});
        setInterval(() => reg.update().catch(() => {}), 60 * 60 * 1000);
        document.addEventListener("visibilitychange", () => {
          if (document.visibilityState === "visible") reg.update().catch(() => {});
        });
      })
      .catch(() => {});
  }
  if (!window.isSecureContext || !crypto.subtle) {
    $("wasm-status").textContent = "HTTPS required";
    showAppError(
      "HTTPS required",
      "Open https://wallet.mastercoin.org/. This wallet cannot start on an insecure page."
    );
    showBanner(
      "This wallet requires HTTPS: open https://wallet.mastercoin.org/ (WebCrypto is unavailable on insecure origins).",
      true
    );
    return;
  }
  try {
    wasm = await MastercoinWasm.load("./mastercoin_wasm.wasm");
    const v = wasm.version();
    $("wasm-status").textContent = "";
    if ($("about-engine")) {
      $("about-engine").textContent = `This copy started correctly (version ${v.crate_version}).`;
    }
  } catch (e) {
    $("wasm-status").textContent = "Could not start";
    showAppError(
      "Wallet could not start",
      "Reload the page. If this persists, the deployment is broken — do not use a cached or third-party copy."
    );
    showBanner(`The wallet could not start (${e.message}). Reload to retry. If this keeps happening, do not use a saved or copied version of the site.`, true);
    return;
  }

  const saved = await idbGet(MCW_KEY);
  shownVault = saved;
  document.querySelectorAll("[data-auth-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("[data-auth-tab]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      showAuthForm(btn.dataset.authTab);
    });
  });
  if (saved) {
    $("tab-unlock").classList.remove("hidden");
    showAuthForm("unlock");
  } else {
    showWelcome();
  }

  $("form-create").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    if (vaultWriteInFlight) return;
    const p1 = $("create-pass").value;
    const p2 = $("create-pass2").value;
    if (p1 !== p2) return showBanner("Passphrases do not match.", true);
    vaultWriteInFlight = true;
    let created = null;
    try {
      const stored = await readShownVault();
      if (stored) {
        showOpenSavedWallet();
        return showBanner(WALLET_ALREADY_SAVED, true);
      }
      created = wasm.createWallet(p1);
      await idbAddNew(MCW_KEY, created.mcw_base64);
      shownVault = created.mcw_base64;
      showBanner("Wallet created. Write down the recovery phrase next.");
      showBackupStep(created, created.mnemonic);
      created = null;
    } catch (e) {
      if (created) {
        try {
          wasm.lockWallet(created.handle);
        } catch (_) {}
      }
      if (e && e.message === "The saved wallet changed. Reload this page.") {
        showOpenSavedWallet();
      }
      showBanner(e.message, true);
    } finally {
      vaultWriteInFlight = false;
      $("create-pass").value = "";
      $("create-pass2").value = "";
    }
  });

  $("form-unlock").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const pass = $("unlock-pass").value;
    $("unlock-pass").value = "";
    try {
      const mcw = await readShownVault();
      if (!isVaultCiphertext(mcw)) return showBanner("No wallet is saved in this browser.", true);
      const unlocked = wasm.unlockMcw(mcw, pass);
      showBanner("Wallet opened.");
      showUnlocked(unlocked);
      await refreshPrivateView();
    } catch (e) {
      showBanner(e.message, true);
    }
  });

  $("form-restore").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    if (vaultWriteInFlight) return;
    const secret = $("restore-secret").value;
    const pass = $("restore-pass").value;
    $("restore-secret").value = "";
    $("restore-pass").value = "";
    vaultWriteInFlight = true;
    let restored = null;
    try {
      const stored = await readShownVault();
      if (stored) {
        showOpenSavedWallet();
        return showBanner(WALLET_ALREADY_SAVED, true);
      }
      restored = wasm.restoreWallet(secret, pass);
      await idbAddNew(MCW_KEY, restored.mcw_base64);
      shownVault = restored.mcw_base64;
      showBanner("Wallet restored.");
      showUnlocked(restored);
      await refreshPrivateView();
      restored = null;
    } catch (e) {
      if (restored) {
        try {
          wasm.lockWallet(restored.handle);
        } catch (_) {}
      }
      if (e && e.message === "The saved wallet changed. Reload this page.") {
        showOpenSavedWallet();
      }
      showBanner(e.message, true);
    } finally {
      vaultWriteInFlight = false;
    }
  });

  $("form-remove-saved").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    if (vaultWriteInFlight) return;
    const typed = ($("remove-saved-confirm").value || "").trim().toLowerCase();
    $("remove-saved-confirm").value = "";
    if (typed !== "remove") {
      return showBanner("Type remove to confirm.", true);
    }
    if (!isVaultCiphertext(shownVault)) {
      return showBanner("No wallet is saved in this browser.", true);
    }
    vaultWriteInFlight = true;
    try {
      await readShownVault();
      await idbDeleteIfMatch(MCW_KEY, shownVault);
      shownVault = null;
      await idbDeleteKey(NOTES_KEY);
      $("tab-unlock").classList.add("hidden");
      showWelcome();
      showBanner("Wallet removed from this browser. Restore it with the recovery phrase if you still have the words.");
    } catch (e) {
      showBanner(e.message, true);
    } finally {
      vaultWriteInFlight = false;
    }
  });

  $("btn-dismiss-backup").addEventListener("click", () => {
    // Acknowledging the backup must erase the plaintext mnemonic /
    // recovery code from the DOM and from the session object alike.
    const sess = session;
    scrubSessionSecrets();
    hideBanner();
    if (sess) {
      showUnlocked(sess);
      refreshPrivateView().catch((e) => showBanner(e.message, true));
    }
    maybeApplyPendingSwUpdate();
  });

  $("btn-lock").addEventListener("click", () => {
    scrubUnlockedDomAndLock();
    $("view-unlocked").classList.add("hidden");
    $("view-locked").classList.remove("hidden");
    showAuthForm("unlock");
    showBanner("Wallet locked.");
    maybeApplyPendingSwUpdate();
  });

  window.addEventListener("pagehide", () => {
    scrubUnlockedDomAndLock();
  });

  const noteFile = $("note-packet-file");
  if (noteFile) {
    noteFile.addEventListener("change", async () => {
      if (!session || !noteFile.files || !noteFile.files[0]) return;
      try {
        requireSavedNotesWritable();
        const packet = await readFileText(noteFile.files[0]);
        wasm.privateImportNote(session.handle, packet);
        await persistPrivateNotes();
        renderPrivateBalance(wasm.privateBalance(session.handle));
        showBanner("Note packet imported. Amounts come from that packet until you import a WAL file.");
      } catch (e) {
        showBanner(e.message, true);
      } finally {
        noteFile.value = "";
      }
    });
  }
  const walFile = $("wal-sync-file");
  if (walFile) {
    walFile.addEventListener("change", async () => {
      if (!session || !walFile.files || !walFile.files[0]) return;
      try {
        requireSavedNotesWritable();
        const walHex = await readFileHex(walFile.files[0]);
        wasm.privateSyncWal(session.handle, walHex);
        await persistPrivateNotes();
        renderPrivateBalance(wasm.privateBalance(session.handle));
        showBanner("Imported WAL file checked. Spent status comes from that file, not from a live chain lookup.");
      } catch (e) {
        showBanner(e.message, true);
      } finally {
        walFile.value = "";
      }
    });
  }

  $("btn-copy-addr").addEventListener("click", async () => {
    const addr = $("primary-addr").value;
    if (!addr) return;
    await navigator.clipboard.writeText(addr);
    markCopied($("btn-copy-addr"));
    showBanner("Address copied.");
  });
  const toggleAddr = $("btn-toggle-addr");
  if (toggleAddr) {
    toggleAddr.addEventListener("click", () => {
      addressExpanded = !addressExpanded;
      renderHomeAddress($("primary-addr").value);
    });
  }

  $("btn-derive-sub").addEventListener("click", () => {
    if (!session) return;
    const sub = wasm.deriveSubaddress(session.handle, 0, nextSubIdx++);
    const el = document.createElement("div");
    el.className = "mono-box";
    el.textContent = groupAddress(sub.address);
    $("subaddr-list").prepend(el);
    if ($("subaddr-empty")) $("subaddr-empty").classList.add("hidden");
  });

  $("btn-build-uri").addEventListener("click", () => {
    if (!session) return;
    try {
      const amountAtomic = wholeUnitsToAtomic($("uri-amount").value, MSC_DECIMALS);
      const rails = paymentRailsCsv(
        [...document.querySelectorAll('input[name="uri-rail"]:checked')].map((el) => el.value)
      );
      const res = wasm.buildPaymentUri({
        recipient: session.address,
        asset_id: 1,
        amount_atomic: Number(amountAtomic),
        rails,
      });
      $("uri-output").textContent = res.uri;
      $("uri-output").classList.remove("hidden");
    } catch (e) {
      clearPaymentLink();
      showBanner(e.message, true);
    }
  });

  $("send-addr").addEventListener("input", () => {
    const val = $("send-addr").value.trim();
    if (!val) {
      $("addr-classification").textContent = "Enter an address to see which network it belongs to and whether it is quantum-safe.";
      return;
    }
    const cls = wasm.validateAddress(val);
    $("addr-classification").textContent = cls.valid
      ? `${cls.private ? "Private Mastercoin address" : cls.label}. Quantum-safe: ${cls.quantum_safe ? "yes" : "no"}. Private: ${cls.private ? "yes" : "no"}.`
      : `This address is not valid: ${cls.error}`;
  });
  $("send-rail").addEventListener("change", refreshEstimate);
  $("req-qs").addEventListener("change", refreshEstimate);

  $("btn-download-mcw").addEventListener("click", async () => {
    let mcw;
    try {
      mcw = await readShownVault();
    } catch (e) {
      return showBanner(e.message, true);
    }
    if (!isVaultCiphertext(mcw)) return showBanner("No wallet is saved in this browser.", true);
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
    if (vaultWriteInFlight) return;
    if (!isVaultCiphertext(shownVault)) return showBanner("No wallet is saved in this browser.", true);
    vaultWriteInFlight = true;
    try {
      await readShownVault();
      await idbDeleteIfMatch(MCW_KEY, shownVault);
      shownVault = null;
      await idbDeleteKey(NOTES_KEY);
      scrubUnlockedDomAndLock();
      $("view-unlocked").classList.add("hidden");
      $("view-locked").classList.remove("hidden");
      $("tab-unlock").classList.add("hidden");
      showWelcome();
      showBanner("Wallet removed from this browser.");
      maybeApplyPendingSwUpdate();
    } catch (e) {
      showBanner(e.message, true);
    } finally {
      vaultWriteInFlight = false;
    }
  });

  setHidden("view-loading", true);
  setHidden("view-error", true);
  setHidden("view-locked", false);
}

if (typeof document !== "undefined") {
  boot();
}
