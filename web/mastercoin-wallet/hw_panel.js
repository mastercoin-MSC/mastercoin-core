// Hardware Wallet & Air-Gapped Signer UI controller for Mastercoin Web Wallet.
// Supports Ledger (WebHID), Trezor (WebUSB), Coldcard/BitBox02/Jade/Keystone/Passport/SeedSigner,
// and DIY Old Android Phone Air-Gapped Signers via BIP-174 PSBTs.
// SECURITY: Never touches or reads the browser hot-wallet vault; never accepts private keys.

import {
  bytesToPsbtBase64,
  connectLedgerWebHid,
  connectTrezorWebUsb,
  getHardwareCapabilities,
  psbtBase64ToBytes,
} from "./hw_wallet.js";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function $(id) {
  return document.getElementById(id);
}

function showHwBanner(msg, isError = false) {
  const el = $("hw-banner");
  if (!el) return;
  el.textContent = msg;
  el.classList.remove("hidden");
  el.classList.toggle("error", Boolean(isError));
}

function clearHwBanner() {
  const el = $("hw-banner");
  if (!el) return;
  el.textContent = "";
  el.classList.add("hidden");
  el.classList.remove("error");
}

class HwWasm {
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
    return new HwWasm(instance);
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

let hwWasmPromise = null;
function getHwWasm() {
  if (!hwWasmPromise) {
    hwWasmPromise = HwWasm.load();
  }
  return hwWasmPromise;
}

function parseStrictUint(raw, label, allowZero = false) {
  const s = String(raw ?? "").trim();
  if (!/^\d+$/.test(s)) {
    throw new Error(`${label} must be a non-negative integer`);
  }
  const n = Number(s);
  if (!Number.isSafeInteger(n) || (allowZero ? n < 0 : n <= 0)) {
    throw new Error(
      allowZero
        ? `${label} must be a safe non-negative integer`
        : `${label} must be a positive safe integer`
    );
  }
  return n;
}

function openHwView() {
  const app = $("app-wallet");
  const hw = $("view-hw");
  if (!hw) return;
  if (app) app.classList.add("hidden");
  for (const el of document.querySelectorAll(".dev-shell")) {
    el.classList.add("hidden");
  }
  hw.classList.remove("hidden");
  clearHwBanner();
}

function closeHwView() {
  const app = $("app-wallet");
  const hw = $("view-hw");
  if (hw) hw.classList.add("hidden");
  if (app) app.classList.remove("hidden");
}

function initHwPanel() {
  const hwView = $("view-hw");
  if (!hwView) return;

  const capEl = $("hw-capabilities");
  if (capEl) {
    const caps = getHardwareCapabilities();
    capEl.textContent =
      `USB Transports — WebHID (Ledger): ${caps.webHid ? "Available" : "Use Chrome/Brave/Edge"} · ` +
      `WebUSB (Trezor): ${caps.webUsb ? "Available" : "Use Chrome/Brave/Edge"} · ` +
      `Air-Gapped BIP-174 PSBT: Ready`;
  }

  for (const id of ["btn-open-hw-welcome", "btn-open-hw-settings"]) {
    const btn = $(id);
    if (btn) btn.addEventListener("click", openHwView);
  }
  const closeBtn = $("btn-close-hw");
  if (closeBtn) closeBtn.addEventListener("click", closeHwView);

  const ledgerBtn = $("btn-hw-ledger");
  if (ledgerBtn) {
    ledgerBtn.addEventListener("click", async () => {
      clearHwBanner();
      try {
        const path = ($("hw-path")?.value || "m/84'/0'/0'").trim();
        const res = await connectLedgerWebHid(path);
        if ($("hw-label")) $("hw-label").value = res.label;
        if ($("hw-kind")) $("hw-kind").value = "ledger";
        if ($("hw-fp")) $("hw-fp").value = res.fingerprint;
        if ($("hw-desc")) $("hw-desc").value = res.descriptor;
        showHwBanner(`Connected ${res.label} (fingerprint ${res.fingerprint}). Click Validate Watch-Only to verify.`);
      } catch (err) {
        showHwBanner(err.message || String(err), true);
      }
    });
  }

  const trezorBtn = $("btn-hw-trezor");
  if (trezorBtn) {
    trezorBtn.addEventListener("click", async () => {
      clearHwBanner();
      try {
        const path = ($("hw-path")?.value || "m/84'/0'/0'").trim();
        const net = ($("hw-network")?.value || "mainnet").trim();
        const coin = net === "mainnet" ? "Bitcoin" : "Testnet";
        const res = await connectTrezorWebUsb(path, coin);
        if ($("hw-label")) $("hw-label").value = res.label;
        if ($("hw-kind")) $("hw-kind").value = "trezor";
        if ($("hw-fp")) $("hw-fp").value = res.fingerprint;
        if ($("hw-desc")) $("hw-desc").value = res.descriptor;
        showHwBanner(`Connected ${res.label} and imported public xpub.`);
      } catch (err) {
        showHwBanner(err.message || String(err), true);
      }
    });
  }

  const validateBtn = $("btn-hw-validate-watch");
  if (validateBtn) {
    validateBtn.addEventListener("click", async () => {
      clearHwBanner();
      try {
        const wasm = await getHwWasm();
        const res = wasm.call(
          wasm.e.wasm_hw_validate_watch_only,
          JSON.stringify({
            label: $("hw-label")?.value || "Hardware Wallet",
            signer_kind: $("hw-kind")?.value || "watch_only",
            fingerprint: $("hw-fp")?.value || "",
            descriptor: $("hw-desc")?.value || "",
            network: $("hw-network")?.value || "mainnet",
          })
        );
        const out = $("hw-watch-out");
        if (out) {
          out.textContent = JSON.stringify(res, null, 2);
          out.classList.remove("hidden");
        }
        showHwBanner(`Validated watch-only signer '${res.label}' (${res.signer_kind}, ${res.network}). No private keys stored.`);
      } catch (err) {
        showHwBanner(err.message || String(err), true);
      }
    });
  }

  const buildPsbtBtn = $("btn-hw-build-psbt");
  if (buildPsbtBtn) {
    buildPsbtBtn.addEventListener("click", async () => {
      clearHwBanner();
      try {
        const wasm = await getHwWasm();
        const prevTxHex = ($("hw-prev-tx")?.value || "").trim();
        const payload = {
          network: $("hw-network")?.value || "mainnet",
          property_id: parseStrictUint($("hw-prop-id")?.value, "Property ID", false),
          amount_atomic: parseStrictUint($("hw-amount")?.value, "Amount (atomic)", false),
          recipient: ($("hw-recipient")?.value || "").trim(),
          txid: ($("hw-txid")?.value || "").trim(),
          vout: parseStrictUint($("hw-vout")?.value, "Funding UTXO vout", true),
          input_sats: parseStrictUint($("hw-input-sats")?.value, "Funding UTXO value (sats)", false),
          input_address: ($("hw-input-addr")?.value || "").trim(),
          change_address: ($("hw-change-addr")?.value || "").trim(),
          fee_sats: parseStrictUint($("hw-fee-sats")?.value, "Miner fee (sats)", false),
        };
        if (prevTxHex) {
          payload.prev_tx_hex = prevTxHex;
        }
        const res = wasm.call(wasm.e.wasm_hw_build_class_c_psbt, JSON.stringify(payload));
        if ($("hw-psbt-out")) $("hw-psbt-out").value = res.psbt_base64;
        if ($("hw-psbt-box")) $("hw-psbt-box").classList.remove("hidden");
        showHwBanner(
          `Built unsigned BIP-174 Class C PSBT (recipient at highest vout #${res.recipient_vout}, change ${res.change_sats} sats, fee ${res.fee_sats} sats).`
        );
      } catch (err) {
        showHwBanner(err.message || String(err), true);
      }
    });
  }

  const dlBtn = $("btn-hw-download-psbt");
  if (dlBtn) {
    dlBtn.addEventListener("click", () => {
      const b64 = ($("hw-psbt-out")?.value || "").trim();
      if (!b64) return;
      const bytes = psbtBase64ToBytes(b64);
      const blob = new Blob([bytes], { type: "application/octet-stream" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "mastercoin-class-c.psbt";
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    });
  }

  const fileInput = $("hw-psbt-file");
  if (fileInput) {
    fileInput.addEventListener("change", async () => {
      const file = fileInput.files && fileInput.files[0];
      if (!file) return;
      const bytes = new Uint8Array(await file.arrayBuffer());
      if ($("hw-inspect-input")) {
        $("hw-inspect-input").value = bytesToPsbtBase64(bytes);
      }
    });
  }

  const inspectBtn = $("btn-hw-inspect-psbt");
  if (inspectBtn) {
    inspectBtn.addEventListener("click", async () => {
      clearHwBanner();
      try {
        const wasm = await getHwWasm();
        const res = wasm.call(
          wasm.e.wasm_hw_inspect_psbt,
          JSON.stringify({ psbt_base64: ($("hw-inspect-input")?.value || "").trim() })
        );
        const out = $("hw-inspect-out");
        if (out) {
          out.textContent = JSON.stringify(res, null, 2);
          out.classList.remove("hidden");
        }
        showHwBanner(
          res.is_signed
            ? `Signed PSBT verified (${res.partial_sig_count} partial / ${res.finalized_count} finalized, exodus_safe=${res.exodus_safe}).`
            : `Unsigned PSBT verified (property #${res.property_id}, recipient vout #${res.recipient_vout}, exodus_safe=${res.exodus_safe}).`
        );
      } catch (err) {
        showHwBanner(err.message || String(err), true);
      }
    });
  }
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initHwPanel);
  } else {
    initHwPanel();
  }
}
