// Old-wallet planner. Builds unsigned transactions only.
// Does not read or write the saved vault, and never asks for keys.

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function $(id) {
  return document.getElementById(id);
}

function showRollBanner(msg, isError) {
  const el = $("roll-banner");
  if (!el) return;
  el.textContent = msg;
  el.classList.remove("hidden");
  el.classList.toggle("error", Boolean(isError));
  if (isError && typeof el.scrollIntoView === "function") {
    el.scrollIntoView({ block: "nearest" });
  }
}

function clearRollBanner() {
  const el = $("roll-banner");
  if (!el) return;
  el.textContent = "";
  el.classList.add("hidden");
  el.classList.remove("error");
}

function field(id) {
  const el = $(id);
  return el ? String(el.value || "").trim() : "";
}

function parseWhole(id, label, { allowZero = false } = {}) {
  const raw = field(id);
  if (!raw) {
    if (allowZero) return 0;
    throw new Error(`Enter ${label}.`);
  }
  if (!/^[0-9]+$/.test(raw)) throw new Error(`${label} must be a whole number.`);
  const n = Number(raw);
  if (!Number.isSafeInteger(n)) throw new Error(`${label} is too large.`);
  if (!allowZero && n <= 0) throw new Error(`${label} must be greater than zero.`);
  return n;
}

class RolloverWasm {
  constructor(instance) {
    const e = instance && instance.exports;
    if (!e) throw new Error("Invalid WASM instance");
    for (const name of [
      "memory",
      "wasm_alloc",
      "wasm_free",
      "wasm_free_string",
      "wasm_assess_address_exposure",
      "wasm_build_rollover_plan",
    ]) {
      if (!(name in e)) throw new Error(`WASM missing export '${name}'`);
    }
    this.e = e;
  }

  static async load(url = "./mastercoin_wasm.wasm") {
    const resp = await fetch(url);
    if (!resp.ok) throw new Error(`Failed to fetch ${url}: ${resp.status}`);
    const bytes = await resp.arrayBuffer();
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
    return new RolloverWasm(instance);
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

function flagLabel(flag) {
  switch (flag) {
    case "pubkey_exposed":
      return "Public key already visible";
    case "legacy_p2pkh":
      return "Older 1... address";
    case "legacy_p2sh":
      return "Older 3... address";
    case "non_pq_script":
      return "Not quantum-safe";
    case "dust_utxo":
      return "Very small Bitcoin output";
    case "frozen_balance":
      return "Some tokens are frozen";
    default:
      return flag;
  }
}

function renderBadges(report) {
  const box = $("roll-badges");
  if (!box) return;
  box.replaceChildren();
  const flags = report.flags || [];
  if (!flags.length) {
    const span = document.createElement("span");
    span.className = "risk-badge ok";
    span.textContent = "No warning flags";
    box.appendChild(span);
    return;
  }
  for (const flag of flags) {
    const span = document.createElement("span");
    span.className = "risk-badge warn";
    span.textContent = flagLabel(flag);
    box.appendChild(span);
  }
}

function collectUtxos() {
  const txid = field("roll-txid");
  if (!txid) throw new Error("Enter the Bitcoin transaction ID.");
  const redeem = field("roll-redeem");
  const utxos = [
    {
      txid,
      vout: parseWhole("roll-vout", "the output number", { allowZero: true }),
      sats: parseWhole("roll-sats", "the Bitcoin amount"),
    },
  ];
  const prev = field("roll-prev-tx");
  if (prev) utxos[0].prev_tx_hex = prev;
  if (redeem) utxos[0].redeem_script_hex = redeem;
  const txid2 = field("roll-txid-2");
  if (txid2) {
    const second = {
      txid: txid2,
      vout: parseWhole("roll-vout-2", "the second output number", { allowZero: true }),
      sats: parseWhole("roll-sats-2", "the second Bitcoin amount"),
    };
    const prev2 = field("roll-prev-tx-2");
    if (prev2) second.prev_tx_hex = prev2;
    if (redeem) second.redeem_script_hex = redeem;
    utxos.push(second);
  }
  return utxos;
}

function collectProperties() {
  const properties = [];
  const msc = parseWhole("roll-msc", "the MSC balance in base units", { allowZero: true });
  if (msc > 0) properties.push({ property_id: 1, balance: msc, ecosystem: 1 });
  const otherId = field("roll-other-id");
  const otherBal = field("roll-other-balance");
  if (otherId || otherBal) {
    const property_id = parseWhole("roll-other-id", "the other property ID");
    const ecosystem = property_id === 2 || property_id >= 0x80000003 ? 2 : 1;
    properties.push({
      property_id,
      balance: parseWhole("roll-other-balance", "the other property balance in base units"),
      ecosystem,
    });
  }
  return properties;
}

function inspectPayload() {
  const address = field("roll-address");
  if (!address) throw new Error("Enter the source address.");
  return {
    address,
    spent_from: Boolean($("roll-spent") && $("roll-spent").checked),
    utxos: collectUtxos(),
    properties: collectProperties(),
  };
}

function planPayload() {
  const payload = inspectPayload();
  const l1 = field("roll-l1-dest");
  if (!l1) throw new Error("Enter the L1 destination.");
  payload.l1_destination = l1;
  payload.fee_rate_sat_vb = parseWhole("roll-fee-rate", "the fee rate in sat/vB");
  payload.order = "send_all_then_btc";
  return payload;
}

function stepTitle(step) {
  if (step.kind === "send_all") {
    return step.ecosystem === 2
      ? "Send all test tokens"
      : "Send all Mastercoin tokens, including MSC";
  }
  if (step.kind === "btc_sweep") return "Move the leftover Bitcoin";
  return step.kind;
}

function clearPlanOutput() {
  if ($("roll-plan-preview")) {
    $("roll-plan-preview").textContent = "";
    $("roll-plan-preview").classList.add("hidden");
  }
  if ($("roll-psbt")) $("roll-psbt").value = "";
  if ($("roll-psbt-box")) $("roll-psbt-box").classList.add("hidden");
}

function renderPlan(plan) {
  const preview = $("roll-plan-preview");
  const lines = [];
  lines.push("Unsigned PSBTs only. Sign offline; this page does not broadcast.");
  lines.push(`source: ${plan.source}`);
  lines.push(`l1_destination: ${plan.l1_destination}`);
  for (const step of plan.steps || []) {
    lines.push("");
    lines.push(`${step.step}. ${stepTitle(step)}`);
    if (step.fee_sats) lines.push(`   Fee: ${step.fee_sats} sats`);
    if (step.psbt_base64) {
      lines.push("   Unsigned file ready.");
    } else {
      lines.push("   Wait until the previous transaction confirms, then build again.");
    }
  }
  preview.textContent = lines.join("\n");
  preview.classList.remove("hidden");
  $("roll-psbt-box").classList.remove("hidden");
  $("roll-psbt").value = (plan.steps || []).map((s) => s.psbt_base64).filter(Boolean).join("\n\n");
}

export function clearRolloverState() {
  clearRollBanner();
  for (const id of [
    "roll-address",
    "roll-txid",
    "roll-sats",
    "roll-other-id",
    "roll-other-balance",
    "roll-txid-2",
    "roll-vout-2",
    "roll-sats-2",
    "roll-redeem",
    "roll-prev-tx",
    "roll-prev-tx-2",
    "roll-l1-dest",
    "roll-psbt",
  ]) {
    if ($(id)) $(id).value = "";
  }
  if ($("roll-vout")) $("roll-vout").value = "0";
  if ($("roll-msc")) $("roll-msc").value = "0";
  if ($("roll-fee-rate")) $("roll-fee-rate").value = "5";
  if ($("roll-spent")) $("roll-spent").checked = false;
  if ($("roll-badges")) $("roll-badges").replaceChildren();
  if ($("roll-inspect-out")) {
    $("roll-inspect-out").textContent = "";
    $("roll-inspect-out").classList.add("hidden");
  }
  clearPlanOutput();
}

async function bootRollover() {
  if (!$("btn-roll-plan")) return;
  let wasm;
  try {
    wasm = await RolloverWasm.load("./mastercoin_wasm.wasm");
  } catch (e) {
    showRollBanner(`The planner could not start (${e.message}).`, true);
    return;
  }

  $("btn-roll-inspect").addEventListener("click", () => {
    clearRollBanner();
    clearPlanOutput();
    try {
      const report = wasm.call(wasm.e.wasm_assess_address_exposure, JSON.stringify(inspectPayload()));
      renderBadges(report);
      const bits = [
        report.pubkey_exposed ? "The public key is already visible." : "The public key is still hidden.",
        report.legacy_p2pkh || report.legacy_p2sh ? "This is an older address type." : "This address type is newer.",
        `Bitcoin available: ${report.total_sats} sats.`,
        `MSC: ${report.msc_balance} base units.`,
      ];
      $("roll-inspect-out").textContent = bits.join(" ");
      $("roll-inspect-out").classList.remove("hidden");
    } catch (e) {
      showRollBanner(e.message, true);
    }
  });

  $("btn-roll-plan").addEventListener("click", () => {
    clearRollBanner();
    clearPlanOutput();
    try {
      const plan = wasm.call(wasm.e.wasm_build_rollover_plan, JSON.stringify(planPayload()));
      renderPlan(plan);
    } catch (e) {
      clearPlanOutput();
      showRollBanner(e.message, true);
    }
  });

  document.querySelectorAll("#view-dev input, #view-dev textarea").forEach((el) => {
    if (!el.id || !el.id.startsWith("roll-")) return;
    const clear = () => clearPlanOutput();
    el.addEventListener("input", clear);
    el.addEventListener("change", clear);
  });

  $("btn-roll-copy-psbt").addEventListener("click", async () => {
    const text = $("roll-psbt").value;
    if (!text) return;
    await navigator.clipboard.writeText(text);
    showRollBanner("Unsigned files copied. Sign them offline. This page never sees the key.", false);
  });

  $("btn-roll-download-psbt").addEventListener("click", () => {
    const text = $("roll-psbt").value;
    if (!text) return;
    const blob = new Blob([text], { type: "text/plain" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "unsigned-rollover-plan.txt";
    a.click();
    URL.revokeObjectURL(url);
  });

  window.addEventListener("mastercoin-wallet-locked", () => {
    clearRolloverState();
  });
  window.addEventListener("pagehide", () => {
    clearRolloverState();
  });
}

if (typeof document !== "undefined") {
  bootRollover();
}
