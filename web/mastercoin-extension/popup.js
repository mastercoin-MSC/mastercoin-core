import { MastercoinWasm } from "./wasm_client.js";

const STORAGE_VAULT = "mcw_encrypted_vault_b64";
const STORAGE_APPROVED = "approved_origins";
const STORAGE_PENDING = "pending_connect_requests";

const $ = (id) => document.getElementById(id);
let wasm = null;
let session = null;
let subIndex = 1;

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

async function renderPendingAndConnected() {
  const pending = await getStore(STORAGE_PENDING, {});
  const pendingKeys = Object.keys(pending);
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
          showBanner("Unlock your vault first to assign an unlinkable msc1... address to this site.", true);
          return;
        }
        // Derive a dedicated unlinkable subaddress per approved origin for privacy.
        const sub = wasm.deriveSubaddress(session.handle, 0, subIndex++);
        const approved = await getStore(STORAGE_APPROVED, {});
        approved[origin] = { address: sub.address, approvedAt: Date.now() };
        delete pending[origin];
        await chrome.storage.local.set({
          [STORAGE_APPROVED]: approved,
          [STORAGE_PENDING]: pending,
        });
        showBanner(`Approved ${origin} with dedicated unlinkable subaddress.`);
        renderPendingAndConnected();
      });

      const rejectBtn = document.createElement("button");
      rejectBtn.className = "btn sm danger";
      rejectBtn.textContent = "Reject";
      rejectBtn.addEventListener("click", async () => {
        delete pending[origin];
        await chrome.storage.local.set({ [STORAGE_PENDING]: pending });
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
  const origins = Object.keys(connected);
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
      delete connected[origin];
      await chrome.storage.local.set({ [STORAGE_APPROVED]: connected });
      renderPendingAndConnected();
    });
    row.append(label, revoke);
    cList.append(row);
  }
}

function showUnlocked(sess, mnemonicOnce = null) {
  session = sess;
  subIndex = 1;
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
    try {
      const created = wasm.createWallet(p1);
      await chrome.storage.local.set({ [STORAGE_VAULT]: created.mcw_base64 });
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
    try {
      const restored = wasm.restoreWallet($("restore-secret").value, $("restore-pass").value);
      await chrome.storage.local.set({ [STORAGE_VAULT]: restored.mcw_base64 });
      $("restore-secret").value = "";
      $("restore-pass").value = "";
      showUnlocked(restored);
      showBanner("Wallet restored and sealed as encrypted MCW1.");
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  $("btn-lock").addEventListener("click", () => {
    if (session) wasm.lockWallet(session.handle);
    session = null;
    $("subaddr-list").textContent = "";
    $("view-unlocked").classList.add("hidden");
    $("view-locked").classList.remove("hidden");
    switchTab("unlock");
    showBanner("Vault locked.");
  });

  $("btn-copy-addr").addEventListener("click", async () => {
    if (!session) return;
    await navigator.clipboard.writeText(session.address);
    showBanner("Copied primary msc1... address.");
  });

  $("btn-subaddr").addEventListener("click", () => {
    if (!session) return;
    const sub = wasm.deriveSubaddress(session.handle, 0, subIndex++);
    const box = document.createElement("div");
    box.className = "mono-box";
    box.textContent = `#${sub.index}: ${sub.address}`;
    $("subaddr-list").prepend(box);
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

init();
