// Cold Storage & Dead-Easy Backup Controller for Mastercoin Web Wallet:
//   1. Dry-run MCW1 backup verification (proves backup + passphrase decrypt cleanly)
//   2. Information-theoretic M-of-N Shamir Secret Sharing over GF(256) (`mscshare1-...`)
//   3. Printable Offline Cold-Storage Emergency Recovery Sheet (`window.print()`)
//
// Zero npm dependencies; verifies pinned mastercoin-wasm-sha256; scrubs secrets on close/pagehide.

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function $(id) {
  return document.getElementById(id);
}

function randomHex32() {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function showColdBanner(msg, isError = false) {
  const el = $("cold-banner");
  if (!el) return;
  el.textContent = msg;
  el.classList.remove("hidden");
  el.classList.toggle("error", Boolean(isError));
}

function clearColdBanner() {
  const el = $("cold-banner");
  if (!el) return;
  el.textContent = "";
  el.classList.add("hidden");
  el.classList.remove("error");
}

function parseStrictUint(raw, label) {
  const s = String(raw ?? "").trim();
  if (!/^\d+$/.test(s)) {
    throw new Error(`${label} must be a positive integer`);
  }
  const n = Number(s);
  if (!Number.isSafeInteger(n) || n <= 0) {
    throw new Error(`${label} must be a positive safe integer`);
  }
  return n;
}

function scrubColdDom() {
  for (const id of [
    "cold-verify-file",
    "cold-verify-mcw",
    "cold-verify-pass",
    "cold-verify-expected",
    "cold-split-secret",
    "cold-combine-input",
  ]) {
    const el = $(id);
    if (el) el.value = "";
  }
  for (const id of ["cold-verify-out", "cold-shares-list", "cold-combine-out"]) {
    const el = $(id);
    if (el) {
      el.textContent = "";
      el.classList.add("hidden");
    }
  }
}

class ColdWasm {
  constructor(instance) {
    this.e = instance.exports;
  }

  static async load() {
    const resp = await fetch("./mastercoin_wasm.wasm");
    if (!resp.ok) throw new Error(`Failed to fetch WASM (${resp.status})`);
    const bytes = new Uint8Array(await resp.arrayBuffer());
    const meta = document.querySelector('meta[name="mastercoin-wasm-sha256"]');
    const expected = meta ? (meta.getAttribute("content") || "").trim().toLowerCase() : "";
    if (expected && expected !== "__wasm_sha256__" && /^[0-9a-f]{64}$/.test(expected)) {
      const hashBuf = await crypto.subtle.digest("SHA-256", bytes);
      const actual = Array.from(new Uint8Array(hashBuf), (b) =>
        b.toString(16).padStart(2, "0")
      ).join("");
      if (actual !== expected) {
        throw new Error("WASM binary integrity mismatch");
      }
    }
    const { instance } = await WebAssembly.instantiate(bytes, {});
    return new ColdWasm(instance);
  }

  call(fn, input) {
    if (typeof input !== "string" || input.includes("\0")) {
      throw new Error("WASM input must be a NUL-free string");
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
      mem.set(encoded, ptr);
      mem[ptr + encoded.length] = 0;
      const outPtr = fn(ptr);
      if (!Number.isInteger(outPtr) || outPtr <= 0) {
        throw new Error("WASM returned null pointer");
      }
      try {
        const memNow = new Uint8Array(this.e.memory.buffer);
        let end = outPtr;
        while (end < memNow.length && memNow[end] !== 0) end++;
        const parsed = JSON.parse(decoder.decode(memNow.subarray(outPtr, end)));
        if (!parsed.ok) throw new Error(parsed.error || "WASM call failed");
        return parsed;
      } finally {
        this.e.wasm_free_string(outPtr);
      }
    } finally {
      encoded.fill(0);
      const memNow = new Uint8Array(this.e.memory.buffer);
      if (ptr + total <= memNow.length) memNow.fill(0, ptr, ptr + total);
      this.e.wasm_free(ptr, total);
    }
  }
}

let coldWasmPromise = null;
function getColdWasm() {
  if (!coldWasmPromise) {
    coldWasmPromise = ColdWasm.load();
  }
  return coldWasmPromise;
}

function openColdView() {
  const cold = $("view-cold");
  if (!cold) return;
  const app = $("app-wallet");
  if (app) app.classList.add("hidden");
  for (const el of document.querySelectorAll(".dev-shell")) {
    el.classList.add("hidden");
  }
  cold.classList.remove("hidden");
  clearColdBanner();
}

function closeColdView() {
  scrubColdDom();
  const cold = $("view-cold");
  const app = $("app-wallet");
  if (cold) cold.classList.add("hidden");
  if (app) app.classList.remove("hidden");
}

function initColdStorage() {
  const coldView = $("view-cold");
  if (!coldView) return;

  for (const id of ["btn-open-cold-settings", "btn-open-cold-welcome"]) {
    const btn = $(id);
    if (btn) btn.addEventListener("click", openColdView);
  }
  const closeBtn = $("btn-close-cold");
  if (closeBtn) closeBtn.addEventListener("click", closeColdView);

  window.addEventListener("pagehide", scrubColdDom);

  // Load .mcw.b64 file into dry-run verifier
  const mcwFile = $("cold-verify-file");
  if (mcwFile) {
    mcwFile.addEventListener("change", async () => {
      const f = mcwFile.files && mcwFile.files[0];
      if (!f) return;
      const text = (await f.text()).trim();
      if ($("cold-verify-mcw")) $("cold-verify-mcw").value = text;
    });
  }

  // 1. Dry-run verify MCW1 backup
  const verifyBtn = $("btn-cold-verify-mcw");
  if (verifyBtn) {
    verifyBtn.addEventListener("click", async () => {
      clearColdBanner();
      try {
        const wasm = await getColdWasm();
        const res = wasm.call(
          wasm.e.wasm_backup_verify_mcw,
          JSON.stringify({
            mcw_base64: ($("cold-verify-mcw")?.value || "").trim(),
            passphrase: $("cold-verify-pass")?.value || "",
            expected_address: ($("cold-verify-expected")?.value || "").trim(),
          })
        );
        if ($("cold-verify-pass")) $("cold-verify-pass").value = "";
        const out = $("cold-verify-out");
        if (out) {
          out.textContent = JSON.stringify(res, null, 2);
          out.classList.remove("hidden");
        }
        showColdBanner(
          res.matches_expected
            ? `Backup verified! Decrypts cleanly to Wallet ID ${res.wallet_id} (${res.address.slice(0, 18)}…).`
            : `Backup decrypted cleanly to ${res.wallet_id}, but address did NOT match expected address.`,
          !res.matches_expected
        );
      } catch (err) {
        showColdBanner(err.message || String(err), true);
      }
    });
  }

  // 2. Split recovery phrase into M-of-N Shamir shares
  const splitBtn = $("btn-cold-split");
  if (splitBtn) {
    splitBtn.addEventListener("click", async () => {
      clearColdBanner();
      try {
        const wasm = await getColdWasm();
        const threshold = parseStrictUint($("cold-threshold")?.value, "Threshold (M)");
        const total = parseStrictUint($("cold-total")?.value, "Total shares (N)");
        const res = wasm.call(
          wasm.e.wasm_backup_split_shares,
          JSON.stringify({
            secret: ($("cold-split-secret")?.value || "").trim(),
            threshold,
            total,
            random_hex: randomHex32(),
          })
        );
        const list = $("cold-shares-list");
        if (list) {
          list.textContent = "";
          res.shares.forEach((share, idx) => {
            const box = document.createElement("div");
            box.className = "mono-box";
            box.textContent = `Share ${idx + 1} of ${res.total} (need ${res.threshold}):\n${share}`;
            list.append(box);
          });
          list.classList.remove("hidden");
        }
        showColdBanner(
          `Created ${res.total} checksummed shares (any ${res.threshold} reconstruct your secret; fewer than ${res.threshold} reveal 0 bits). Store each share in a separate physical location.`
        );
      } catch (err) {
        showColdBanner(err.message || String(err), true);
      }
    });
  }

  // 3. Reconstruct / test M-of-N Shamir shares
  const combineBtn = $("btn-cold-combine");
  if (combineBtn) {
    combineBtn.addEventListener("click", async () => {
      clearColdBanner();
      try {
        const rawLines = ($("cold-combine-input")?.value || "")
          .split(/\r?\n/)
          .map((s) => s.trim())
          .filter((s) => s.length > 0);
        const wasm = await getColdWasm();
        const res = wasm.call(
          wasm.e.wasm_backup_combine_shares,
          JSON.stringify({ shares: rawLines })
        );
        const out = $("cold-combine-out");
        if (out) {
          out.textContent = `Recovered (${res.shares_used}-of-${res.total}, threshold ${res.threshold}):\n${res.secret}`;
          out.classList.remove("hidden");
        }
        showColdBanner("Shamir recovery test succeeded! Clear this screen when done.");
      } catch (err) {
        showColdBanner(err.message || String(err), true);
      }
    });
  }

  // 4. Print blank offline cold-storage recovery sheet
  const printBtn = $("btn-cold-print");
  if (printBtn) {
    printBtn.addEventListener("click", () => {
      window.print();
    });
  }

  const scrubBtn = $("btn-cold-scrub");
  if (scrubBtn) {
    scrubBtn.addEventListener("click", () => {
      scrubColdDom();
      showColdBanner("Cleared all recovery inputs and shares from screen.");
    });
  }
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initColdStorage);
  } else {
    initColdStorage();
  }
}
