import { MastercoinWasm } from "./wasm_client.js";
import { isValidOrigin } from "./background.js";
import { freebayTrustStrip, validateFreebayCheckout } from "./uri_parser.js";

export { freebayTrustStrip, validateFreebayCheckout };
export const STORAGE_PENDING_CHECKOUT = "pending_freebay_checkouts";
export const STORAGE_APPROVED_CHECKOUT = "approved_freebay_checkouts";

/** Pure view model for the Freebay 1-Tap Checkout Sheet (no DOM, unit-testable). */
export function buildFreebayCheckoutViewModel(checkout, { trusted = false } = {}) {
  const validated = validateFreebayCheckout(checkout);
  if (!validated.ok) return { ok: false, error: validated.error };
  const value = validated.value;
  const strip = freebayTrustStrip({
    trusted: trusted || value.trusted === true,
    amountAtomic: BigInt(value.amount_atomic),
    adaptorPoint: value.adaptor_point,
  });
  return {
    ok: true,
    value: {
      ...value,
      trust: strip,
      trust_label: strip.label,
      adaptor_badge: strip.adaptor_badge,
      gas_label: strip.gas_label,
      undo_label: strip.undo_label,
      undo_window_minutes: strip.undo_window_minutes,
      rail: value.rail,
    },
  };
}

/**
 * Origin-isolated popup approval: a pending checkout stored under one origin
 * can only be approved for that exact origin. Approval is the ONLY path from
 * pending to approved — background/dApp code can never approve or sign.
 */
export async function approvePendingFreebayCheckout(origin, storageApi = chrome.storage.local) {
  if (!isValidOrigin(origin)) return { ok: false, error: "Invalid origin" };
  const res = await storageApi.get(STORAGE_PENDING_CHECKOUT);
  const pending = res[STORAGE_PENDING_CHECKOUT] ?? {};
  if (!pending || typeof pending !== "object" || !Object.hasOwn(pending, origin)) {
    return { ok: false, error: "No pending Freebay checkout for this origin" };
  }
  const entry = pending[origin];
  if (!entry || entry.origin !== origin) {
    return { ok: false, error: "Pending checkout origin mismatch — refused" };
  }
  const approvedRes = await storageApi.get(STORAGE_APPROVED_CHECKOUT);
  const approved = { ...(approvedRes[STORAGE_APPROVED_CHECKOUT] ?? {}) };
  approved[origin] = { ...entry, approvedAt: Date.now(), status: "user-confirmed" };
  const nextPending = { ...pending };
  delete nextPending[origin];
  await storageApi.set({
    [STORAGE_PENDING_CHECKOUT]: nextPending,
    [STORAGE_APPROVED_CHECKOUT]: approved,
  });
  return { ok: true, value: approved[origin] };
}

export async function rejectPendingFreebayCheckout(origin, storageApi = chrome.storage.local) {
  if (!isValidOrigin(origin)) return { ok: false, error: "Invalid origin" };
  const res = await storageApi.get(STORAGE_PENDING_CHECKOUT);
  const pending = { ...(res[STORAGE_PENDING_CHECKOUT] ?? {}) };
  if (!Object.hasOwn(pending, origin)) return { ok: false, error: "No pending Freebay checkout for this origin" };
  delete pending[origin];
  await storageApi.set({ [STORAGE_PENDING_CHECKOUT]: pending });
  return { ok: true };
}

export const STORAGE_VAULT = "mcw_encrypted_vault_b64";
export const STORAGE_APPROVED = "approved_origins";
export const STORAGE_PENDING = "pending_connect_requests";
export const STORAGE_NEXT_SUBINDEX = "next_subaddress_index";
const CLIPBOARD_CLEAR_MS = 60_000;

const $ = (id) => document.getElementById(id);
let wasm = null;
let session = null;
let clipboardTimer = null;

function showBanner(msg, isErr = false) {
  const b = $("banner");
  b.textContent = msg;
  b.classList.toggle("error", isErr);
  b.classList.remove("hidden");
}

async function getStore(key, fallback) {
  const res = await chrome.storage.local.get(key);
  return res[key] ?? fallback;
}

/**
 * Allocate the next monotonic subaddress index persisted in storage so distinct
 * popup sessions and approved origins NEVER reuse the same subaddress index.
 */
export async function allocateNextSubaddressIndex(storageApi = chrome.storage.local) {
  const res = await storageApi.get(STORAGE_NEXT_SUBINDEX);
  const raw = res[STORAGE_NEXT_SUBINDEX];
  const idx = typeof raw === "number" && Number.isSafeInteger(raw) && raw >= 1 ? raw : 1;
  await storageApi.set({ [STORAGE_NEXT_SUBINDEX]: idx + 1 });
  return idx;
}

function scrubDomSecrets() {
  const mBox = $("mnemonic-once");
  if (mBox) {
    mBox.textContent = "";
    mBox.classList.add("hidden");
  }
  const pAddr = $("primary-addr");
  if (pAddr) pAddr.textContent = "";
  const sList = $("subaddr-list");
  if (sList) sList.textContent = "";
  for (const id of [
    "create-pass",
    "create-pass2",
    "unlock-pass",
    "restore-secret",
    "restore-pass",
  ]) {
    const el = $(id);
    if (el) el.value = "";
  }
}

function lockAndScrub(showUi = false) {
  if (session && wasm) {
    try {
      wasm.lockWallet(session.handle);
    } catch {
      // Best-effort zeroization on lock/unload.
    }
  }
  session = null;
  scrubDomSecrets();
  if (showUi) {
    $("view-unlocked").classList.add("hidden");
    $("view-locked").classList.remove("hidden");
    switchTab("unlock");
    showBanner("Vault locked.");
  }
}

async function confirmVaultOverwriteIfExists() {
  const existing = await getStore(STORAGE_VAULT, null);
  if (!existing) return true;
  return window.confirm(
    "An encrypted Mastercoin MCW1 vault already exists in this browser. Overwriting it will permanently erase the previous vault unless you have backed up its 24-word seed or MCW1 file. Continue?"
  );
}

async function renderFreebayPending() {
  const section = $("freebay-section");
  if (!section) return;
  const pending = await getStore(STORAGE_PENDING_CHECKOUT, {});
  const list = $("freebay-pending-list");
  list.textContent = "";
  const origins = Object.keys(pending).filter(isValidOrigin);
  if (origins.length === 0) {
    section.classList.add("hidden");
    return;
  }
  section.classList.remove("hidden");
  for (const origin of origins) {
    const entry = pending[origin];
    const vm = buildFreebayCheckoutViewModel(entry?.checkout ?? {});
    const row = document.createElement("div");
    row.className = "stack freebay-row";
    const title = document.createElement("span");
    title.className = "muted";
    title.textContent = origin;
    row.append(title);
    if (vm.ok) {
      const detail = document.createElement("span");
      detail.className = "mono-box";
      detail.textContent = `${vm.value.kind} · amount ${vm.value.amount_atomic} · rail ${vm.value.rail} · seller ${vm.value.seller}`;
      row.append(detail);
      $("freebay-trust-label").textContent = vm.value.trust_label;
      const badge = $("freebay-adaptor-badge");
      if (vm.value.adaptor_badge) {
        badge.textContent = vm.value.adaptor_badge;
        badge.classList.remove("hidden");
      } else {
        badge.textContent = "";
        badge.classList.add("hidden");
      }
      const railSel = $("freebay-rail");
      if (railSel) railSel.value = vm.value.rail;
    } else {
      const detail = document.createElement("span");
      detail.className = "muted";
      detail.textContent = `Invalid checkout refused: ${vm.error}`;
      row.append(detail);
    }
    const actions = document.createElement("div");
    actions.className = "row";
    const confirmBtn = document.createElement("button");
    confirmBtn.className = "btn sm primary";
    confirmBtn.textContent = "Confirm Checkout";
    confirmBtn.addEventListener("click", async () => {
      const res = await approvePendingFreebayCheckout(origin);
      showBanner(res.ok ? `Freebay checkout confirmed for ${origin}.` : res.error, !res.ok);
      renderPendingAndConnected();
    });
    const rejectBtn = document.createElement("button");
    rejectBtn.className = "btn sm danger";
    rejectBtn.textContent = "Reject";
    rejectBtn.addEventListener("click", async () => {
      await rejectPendingFreebayCheckout(origin);
      renderPendingAndConnected();
    });
    actions.append(confirmBtn, rejectBtn);
    row.append(actions);
    list.append(row);
  }
}

async function renderPendingAndConnected() {
  await renderFreebayPending();
  const pending = await getStore(STORAGE_PENDING, {});
  const pendingKeys = Object.keys(pending).filter(isValidOrigin);
  const pSec = $("pending-section");
  const pList = $("pending-list");
  pList.textContent = "";

  if (pendingKeys.length > 0) {
    pSec.classList.remove("hidden");
    for (const origin of pendingKeys) {
      const row = document.createElement("div");
      row.className = "row-between";
      const label = document.createElement("span");
      label.className = "muted";
      label.textContent = origin;

      const actions = document.createElement("div");
      actions.className = "row";

      const approveBtn = document.createElement("button");
      approveBtn.className = "btn sm primary";
      approveBtn.textContent = "Approve";
      approveBtn.addEventListener("click", async () => {
        if (!session) {
          showBanner(
            "Unlock your vault first to assign an unlinkable msc1... address to this site.",
            true
          );
          return;
        }
        try {
          // Re-read fresh storage so concurrent connect/disconnect events are never clobbered.
          const [freshPending, freshApproved] = await Promise.all([
            getStore(STORAGE_PENDING, {}),
            getStore(STORAGE_APPROVED, {}),
          ]);
          let assignedAddr =
            Object.hasOwn(freshApproved, origin) && freshApproved[origin]?.address
              ? freshApproved[origin].address
              : null;
          if (!assignedAddr) {
            const idx = await allocateNextSubaddressIndex();
            const sub = wasm.deriveSubaddress(session.handle, 0, idx);
            assignedAddr = sub.address;
          }
          freshApproved[origin] = { address: assignedAddr, approvedAt: Date.now() };
          delete freshPending[origin];
          await chrome.storage.local.set({
            [STORAGE_APPROVED]: freshApproved,
            [STORAGE_PENDING]: freshPending,
          });
          showBanner(`Approved ${origin} with dedicated unlinkable subaddress.`);
          renderPendingAndConnected();
        } catch (err) {
          showBanner(err.message || String(err), true);
        }
      });

      const rejectBtn = document.createElement("button");
      rejectBtn.className = "btn sm danger";
      rejectBtn.textContent = "Reject";
      rejectBtn.addEventListener("click", async () => {
        const freshPending = await getStore(STORAGE_PENDING, {});
        delete freshPending[origin];
        await chrome.storage.local.set({ [STORAGE_PENDING]: freshPending });
        renderPendingAndConnected();
      });

      actions.append(approveBtn, rejectBtn);
      row.append(label, actions);
      pList.append(row);
    }
  } else {
    pSec.classList.add("hidden");
  }

  const connected = await getStore(STORAGE_APPROVED, {});
  const cList = $("connected-list");
  cList.textContent = "";
  const origins = Object.keys(connected).filter(isValidOrigin);
  if (origins.length === 0) {
    const empty = document.createElement("p");
    empty.className = "muted";
    empty.textContent = "No connected sites yet.";
    cList.append(empty);
    return;
  }
  for (const origin of origins) {
    const row = document.createElement("div");
    row.className = "row-between";
    const label = document.createElement("span");
    label.className = "muted";
    label.textContent = origin;

    const revoke = document.createElement("button");
    revoke.className = "btn sm danger";
    revoke.textContent = "Revoke";
    revoke.addEventListener("click", async () => {
      const freshConnected = await getStore(STORAGE_APPROVED, {});
      delete freshConnected[origin];
      await chrome.storage.local.set({ [STORAGE_APPROVED]: freshConnected });
      renderPendingAndConnected();
    });
    row.append(label, revoke);
    cList.append(row);
  }
}

function showUnlocked(sess, mnemonicOnce = null) {
  session = sess;
  $("view-locked").classList.add("hidden");
  $("view-unlocked").classList.remove("hidden");
  $("primary-addr").textContent = sess.address;
  const mBox = $("mnemonic-once");
  if (mnemonicOnce) {
    mBox.textContent = `SAVE THIS 24-WORD SEED OFFLINE (shown once): ${mnemonicOnce}`;
    mBox.classList.remove("hidden");
  } else {
    mBox.textContent = "";
    mBox.classList.add("hidden");
  }
  renderPendingAndConnected();
}

function switchTab(name) {
  document.querySelectorAll(".tab").forEach((el) => {
    el.classList.toggle("active", el.dataset.tab === name);
  });
  ["create", "unlock", "restore"].forEach((t) => {
    $(`form-${t}`).classList.toggle("hidden", t !== name);
  });
}

async function init() {
  window.addEventListener("pagehide", () => lockAndScrub(false));

  document.querySelectorAll(".tab").forEach((el) => {
    el.addEventListener("click", () => switchTab(el.dataset.tab));
  });

  try {
    wasm = await MastercoinWasm.load(chrome.runtime.getURL("mastercoin_wasm.wasm"));
    const v = wasm.version();
    $("wasm-pill").textContent = `WASM v${v.version}`;
  } catch (e) {
    $("wasm-pill").textContent = "WASM Error";
    showBanner(`Failed to load mastercoin_wasm.wasm: ${e.message}`, true);
    return;
  }

  const savedMcw = await getStore(STORAGE_VAULT, null);
  if (savedMcw) {
    switchTab("unlock");
  }
  await renderPendingAndConnected();

  $("form-create").addEventListener("submit", async (e) => {
    e.preventDefault();
    const p1 = $("create-pass").value;
    const p2 = $("create-pass2").value;
    if (p1 !== p2) return showBanner("Passphrases do not match.", true);
    if (!(await confirmVaultOverwriteIfExists())) {
      return showBanner("Cancelled — existing encrypted vault preserved.");
    }
    try {
      const created = wasm.createWallet(p1);
      await chrome.storage.local.set({
        [STORAGE_VAULT]: created.mcw_base64,
        [STORAGE_APPROVED]: {},
        [STORAGE_NEXT_SUBINDEX]: 1,
      });
      $("create-pass").value = "";
      $("create-pass2").value = "";
      showUnlocked(created, created.mnemonic);
      showBanner("Encrypted MCW1 vault created locally.");
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  $("form-unlock").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const mcw = await getStore(STORAGE_VAULT, null);
      if (!mcw) return showBanner("No saved vault found.", true);
      const unlocked = wasm.unlockMcw(mcw, $("unlock-pass").value);
      $("unlock-pass").value = "";
      showUnlocked(unlocked);
      showBanner("Vault unlocked.");
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  $("form-restore").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!(await confirmVaultOverwriteIfExists())) {
      return showBanner("Cancelled — existing encrypted vault preserved.");
    }
    try {
      const restored = wasm.restoreWallet($("restore-secret").value, $("restore-pass").value);
      await chrome.storage.local.set({
        [STORAGE_VAULT]: restored.mcw_base64,
        [STORAGE_APPROVED]: {},
        [STORAGE_NEXT_SUBINDEX]: 1,
      });
      $("restore-secret").value = "";
      $("restore-pass").value = "";
      showUnlocked(restored);
      showBanner("Wallet restored and sealed as encrypted MCW1.");
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  $("btn-lock").addEventListener("click", () => lockAndScrub(true));

  const undoToggle = $("freebay-undo-toggle");
  if (undoToggle) {
    undoToggle.addEventListener("change", () => {
      $("freebay-undo-status").textContent = undoToggle.checked
        ? "Pending · Final in 45 min"
        : "Final immediately on confirmation";
    });
  }
  const protectionToggle = $("freebay-protection-toggle");
  if (protectionToggle) {
    protectionToggle.addEventListener("change", () => {
      $("freebay-trust-label").textContent = protectionToggle.checked
        ? "Add Buyer Protection · +0.5% · 7d Auto-Refund"
        : "Pay Direct · 0% Fee";
    });
  }

  $("btn-copy-addr").addEventListener("click", async () => {
    if (!session) return;
    try {
      await navigator.clipboard.writeText(session.address);
      if (clipboardTimer) clearTimeout(clipboardTimer);
      clipboardTimer = setTimeout(() => {
        navigator.clipboard.writeText("").catch(() => {});
        clipboardTimer = null;
      }, CLIPBOARD_CLEAR_MS);
      showBanner("Copied primary msc1... address (auto-clears in 60s).");
    } catch (err) {
      showBanner(`Clipboard write failed: ${err.message || String(err)}`, true);
    }
  });

  $("btn-subaddr").addEventListener("click", async () => {
    if (!session) return;
    try {
      const idx = await allocateNextSubaddressIndex();
      const sub = wasm.deriveSubaddress(session.handle, 0, idx);
      const box = document.createElement("div");
      box.className = "mono-box";
      box.textContent = `#${sub.index}: ${sub.address}`;
      $("subaddr-list").prepend(box);
    } catch (err) {
      showBanner(err.message || String(err), true);
    }
  });

  $("btn-export-mcw").addEventListener("click", async () => {
    const mcw = await getStore(STORAGE_VAULT, null);
    if (!mcw) return showBanner("No encrypted MCW1 vault to export.", true);
    const blob = new Blob([mcw], { type: "text/plain" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "mastercoin-vault.mcw.b64";
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    showBanner("Downloaded encrypted MCW1 backup.");
  });
}

if (typeof document !== "undefined") {
  init();
}
