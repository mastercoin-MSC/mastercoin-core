// Roll / Upgrade Wallet — read-only inspect + unsigned PSBT planner.
// Never asks for a WIF, seed, or private key. High-value keys stay air-gapped.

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
}

function clearRollBanner() {
  const el = $("roll-banner");
  if (!el) return;
  el.textContent = "";
  el.classList.add("hidden");
  el.classList.remove("error");
}

function parseJsonField(id, fallback) {
  const raw = ($(id).value || "").trim();
  if (!raw) return fallback;
  return JSON.parse(raw);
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

function renderBadges(report) {
  const box = $("roll-badges");
  box.replaceChildren();
  const flags = report.flags || [];
  if (!flags.length) {
    const span = document.createElement("span");
    span.className = "risk-badge ok";
    span.textContent = "no risk flags";
    box.appendChild(span);
    return;
  }
  for (const flag of flags) {
    const span = document.createElement("span");
    span.className = "risk-badge warn";
    span.textContent = flag;
    box.appendChild(span);
  }
}

function inspectPayload() {
  const address = ($("roll-address").value || "").trim();
  if (!address) throw new Error("Enter a source Bitcoin address");
  const xpub = ($("roll-xpub").value || "").trim();
  const payload = {
    address,
    spent_from: $("roll-spent").checked,
    utxos: parseJsonField("roll-utxos", []),
    properties: parseJsonField("roll-properties", []),
  };
  if (xpub) payload.watch_only_xpub = xpub;
  return payload;
}

function planPayload() {
  const payload = inspectPayload();
  const destMode = $("roll-dest-mode").value;
  const l1 = ($("roll-l1-dest").value || "").trim();
  const shield = ($("roll-shield-dest").value || "").trim();
  if (!l1) throw new Error("Enter a hashed-at-rest L1 destination (1... / 3...)");
  payload.l1_destination = l1;
  if (shield) payload.shield_destination = shield;
  payload.fee_rate_sat_vb = Number($("roll-fee-rate").value || "5");
  payload.order = "send_all_then_btc";
  if (destMode === "fresh") {
    payload.fresh_vault = true;
  }
  return payload;
}

function renderPlan(plan) {
  const preview = $("roll-plan-preview");
  const lines = [];
  lines.push(`source: ${plan.source}`);
  lines.push(`L1 destination: ${plan.l1_destination}`);
  if (plan.shield_destination) lines.push(`shield target: ${plan.shield_destination}`);
  lines.push(`order: ${(plan.order || []).join(" -> ")}`);
  lines.push(`reserved BTC sweep sats: ${plan.reserved_btc_sweep_sats}`);
  for (const step of plan.steps || []) {
    lines.push("");
    lines.push(`step ${step.step}: ${step.kind}${step.ecosystem ? " ecosystem " + step.ecosystem : ""}`);
    lines.push(`  fee_sats=${step.fee_sats} reserved=${step.reserved_sats}`);
    if (step.psbt_base64) {
      lines.push(`  PSBT: ${step.psbt_base64}`);
    } else {
      lines.push("  PSBT pending: confirm the previous Send All, then paste the change outpoint and rebuild");
    }
  }
  preview.textContent = lines.join("\n");
  preview.classList.remove("hidden");
  $("roll-psbt-box").classList.remove("hidden");
  const firstPsbt = (plan.steps || []).map((s) => s.psbt_base64).filter(Boolean).join("\n\n");
  $("roll-psbt").value = firstPsbt;
}

async function bootRollover() {
  let wasm;
  try {
    wasm = await RolloverWasm.load("./mastercoin_wasm.wasm");
  } catch (e) {
    showRollBanner(`Rollover planner WASM unavailable (${e.message})`, true);
    return;
  }

  $("btn-roll-inspect").addEventListener("click", () => {
    clearRollBanner();
    try {
      const report = wasm.call(wasm.e.wasm_assess_address_exposure, JSON.stringify(inspectPayload()));
      renderBadges(report);
      $("roll-inspect-out").textContent = JSON.stringify(report, null, 2);
      $("roll-inspect-out").classList.remove("hidden");
    } catch (e) {
      showRollBanner(e.message, true);
    }
  });

  $("btn-roll-plan").addEventListener("click", () => {
    clearRollBanner();
    try {
      const plan = wasm.call(wasm.e.wasm_build_rollover_plan, JSON.stringify(planPayload()));
      renderPlan(plan);
    } catch (e) {
      showRollBanner(e.message, true);
    }
  });

  $("btn-roll-copy-psbt").addEventListener("click", async () => {
    const text = $("roll-psbt").value;
    if (!text) return;
    await navigator.clipboard.writeText(text);
    showRollBanner("Unsigned PSBT copied. Sign it offline; this page never sees the key.", false);
  });

  $("btn-roll-download-psbt").addEventListener("click", () => {
    const text = $("roll-psbt").value;
    if (!text) return;
    const blob = new Blob([text], { type: "text/plain" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "migration_psbt.psbt.b64";
    a.click();
    URL.revokeObjectURL(url);
  });

  $("roll-dest-mode").addEventListener("change", () => {
    const fresh = $("roll-dest-mode").value === "fresh";
    $("roll-fresh-note").classList.toggle("hidden", !fresh);
  });
}

bootRollover();
