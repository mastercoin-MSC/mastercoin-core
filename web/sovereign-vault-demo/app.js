/* Sovereign Vault demo UI. Depends on vault.js. No innerHTML, no network besides optional local WASM. */
(function () {
  "use strict";

  const V = globalThis.SovereignVault;
  const $ = (id) => document.getElementById(id);
  let record = null;
  let proof = null;
  let wasmVerify = null;

  function showBanner(msg, isErr) {
    const b = $("banner");
    b.textContent = msg;
    b.classList.toggle("error", !!isErr);
    b.classList.remove("hidden");
  }

  function setText(id, value) {
    $(id).textContent = value;
  }

  function refreshVaultStatus() {
    if (!record) {
      setText("vault-status", "—");
      setText("hold-status", "—");
      setText("fence-status", "—");
      return;
    }
    setText("vault-status", record.vaultStatus);
    setText("hold-status", record.legalHold ? record.holdId : "none");
    setText(
      "fence-status",
      record.legalHold
        ? "legal-hold fence active: deletion blocked"
        : "mutable / no hold"
    );
  }

  function fillDiscloseOptions() {
    const sel = $("disclose-attr");
    sel.replaceChildren();
    if (!record) {
      sel.disabled = true;
      return;
    }
    for (const leaf of record.leaves) {
      const opt = document.createElement("option");
      opt.value = leaf.name;
      opt.textContent = leaf.name;
      sel.appendChild(opt);
    }
    const preferred = record.leaves.find((l) => l.name === "policy_active" || l.name === "owner_verified");
    if (preferred) sel.value = preferred.name;
    sel.disabled = false;
  }

  function publicRecordView() {
    return {
      kind: record.kind,
      encrypted: record.encrypted,
      attribute_commitments: record.leaves.map((l) => ({
        index: l.index,
        name: l.name,
        chain_hash: l.chain_hash,
      })),
      note: "Raw attribute values stay in this tab. Ciphertext is local-only.",
    };
  }

  async function createRecord(kind, passphrase) {
    record = await V.createLocalRecord({ kind, passphrase });
    proof = null;
    $("btn-seal").disabled = false;
    $("btn-hold").disabled = false;
    $("btn-release").disabled = false;
    $("btn-export").disabled = true;
    $("btn-copy").disabled = true;
    fillDiscloseOptions();
    refreshVaultStatus();
    $("out-record").textContent = JSON.stringify(publicRecordView(), null, 2);
    $("out-anchor").textContent = "Anchor not sealed.";
    $("out-proof").textContent = "No proof exported.";
    showBanner("Encrypted record created locally. Raw fields were not exported.");
  }

  function seal() {
    if (!record) return;
    const anchor = V.sealAnchor(record, 1);
    refreshVaultStatus();
    $("btn-export").disabled = false;
    $("out-anchor").textContent = JSON.stringify(anchor, null, 2);
    showBanner("Zero-PII DCAN v1 anchor sealed. OP_RETURN bytes are ready to inspect.");
  }

  function exportProof() {
    if (!record || !record.anchor) return;
    proof = V.exportSelectiveProof(record, $("disclose-attr").value);
    const json = JSON.stringify(proof, null, 2);
    $("out-proof").textContent = json;
    $("verify-input").value = json;
    $("btn-copy").disabled = false;
    showBanner("Selective disclosure proof exported. Only one attribute is revealed.");
  }

  function setResult(result) {
    const pill = $("verify-state");
    pill.className = "result-pill " + (
      result.state === "PASS" ? "pass" : result.state === "LEGAL-HOLD" ? "hold" : "tampered"
    );
    pill.textContent = result.state;
    $("out-verify").textContent = JSON.stringify(result, null, 2);
  }

  async function tryLoadWasm() {
    // Optional compiled module: only fetch when explicitly requested so the
    // default static demo never 404s on a missing mastercoin_wasm.wasm.
    if (!/[?&]wasm=1(?:&|$)/.test(location.search)) {
      return;
    }
    try {
      const resp = await fetch("./mastercoin_wasm.wasm");
      if (!resp.ok) return;
      const bytes = await resp.arrayBuffer();
      const { instance } = await WebAssembly.instantiate(bytes, {});
      const e = instance.exports;
      if (!e.wasm_verify_l1_anchor || !e.wasm_alloc || !e.wasm_free || !e.wasm_free_string || !e.memory) {
        return;
      }
      wasmVerify = (params) => {
        const encoded = new TextEncoder().encode(params);
        const total = encoded.length + 1;
        const ptr = e.wasm_alloc(total);
        if (!ptr) throw new Error("WASM alloc failed");
        const mem = new Uint8Array(e.memory.buffer);
        mem.set(encoded, ptr);
        mem[ptr + encoded.length] = 0;
        const outPtr = e.wasm_verify_l1_anchor(ptr);
        e.wasm_free(ptr, total);
        let end = outPtr;
        const mem2 = new Uint8Array(e.memory.buffer);
        while (end < mem2.length && mem2[end] !== 0) end++;
        const text = new TextDecoder().decode(mem2.subarray(outPtr, end));
        e.wasm_free_string(outPtr);
        return JSON.parse(text);
      };
      $("engine-status").textContent = "WASM + JS verifier ready";
    } catch (_err) {
      wasmVerify = null;
    }
  }

  async function verifyCurrent() {
    let bundle;
    try {
      bundle = JSON.parse($("verify-input").value);
    } catch (_err) {
      setResult({ state: "TAMPERED", valid: false, domain: "", root_hex: "", error: "malformed JSON" });
      return;
    }
    const jsResult = V.verifyProofBundle(bundle);
    if (wasmVerify && jsResult.valid) {
      try {
        const wasmResult = wasmVerify(JSON.stringify(V.flattenForWasm(bundle)));
        jsResult.wasm = wasmResult;
        if (!wasmResult.valid) {
          jsResult.state = "TAMPERED";
          jsResult.valid = false;
          jsResult.error = wasmResult.error || "WASM verifier rejected the proof";
        }
      } catch (err) {
        jsResult.wasm_error = err && err.message ? err.message : String(err);
      }
    }
    setResult(jsResult);
  }

  $("form-create").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    try {
      await createRecord($("record-kind").value, $("vault-pass").value);
    } catch (err) {
      showBanner(err && err.message ? err.message : String(err), true);
    }
  });

  $("btn-fixture").addEventListener("click", async () => {
    $("record-kind").value = "insurance_policy";
    $("vault-pass").value = "demo-passphrase";
    try {
      await createRecord("insurance_policy", "demo-passphrase");
    } catch (err) {
      showBanner(err && err.message ? err.message : String(err), true);
    }
  });

  $("btn-seal").addEventListener("click", () => {
    try { seal(); } catch (err) { showBanner(String(err.message || err), true); }
  });

  $("btn-hold").addEventListener("click", () => {
    if (!record) return;
    record.legalHold = true;
    record.holdId = "HOLD-DEMO-001";
    record.vaultStatus = "legal_hold";
    if (record.anchor) V.sealAnchor(record, 1);
    refreshVaultStatus();
    if (record.anchor) $("out-anchor").textContent = JSON.stringify(record.anchor, null, 2);
    showBanner("Legal hold HOLD-DEMO-001 placed. PropertyVault deletion fence is active.");
  });

  $("btn-release").addEventListener("click", () => {
    if (!record) return;
    record.legalHold = false;
    record.holdId = "";
    record.vaultStatus = "active";
    if (record.anchor) V.sealAnchor(record, 1);
    refreshVaultStatus();
    if (record.anchor) $("out-anchor").textContent = JSON.stringify(record.anchor, null, 2);
    showBanner("Legal hold released.");
  });

  $("form-disclose").addEventListener("submit", (ev) => {
    ev.preventDefault();
    try { exportProof(); } catch (err) { showBanner(String(err.message || err), true); }
  });

  $("btn-copy").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText($("out-proof").textContent);
      showBanner("Proof JSON copied.");
    } catch (_err) {
      showBanner("Copy failed; select the JSON manually.", true);
    }
  });

  $("btn-verify").addEventListener("click", () => { verifyCurrent(); });

  $("btn-tamper").addEventListener("click", () => {
    try {
      const bundle = JSON.parse($("verify-input").value);
      if (!bundle.disclosed) throw new Error("no disclosed attribute to tamper");
      bundle.disclosed.value = String(bundle.disclosed.value) + "-tampered";
      $("verify-input").value = JSON.stringify(bundle, null, 2);
      verifyCurrent();
    } catch (err) {
      showBanner(err && err.message ? err.message : String(err), true);
    }
  });

  tryLoadWasm();
})();
