/* Mastercoin home-services demo: installation flow. All UI text via textContent. */
"use strict";
const $ = (id) => document.getElementById(id);
let token = "";
let currentId = null;

async function api(path, opts) {
  const r = await fetch(path, opts);
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(d.error || ("HTTP " + r.status));
  return d;
}
function post(path, payload) {
  return api(path, { method: "POST",
    headers: { "Content-Type": "application/json", "X-Demo-Token": token },
    body: JSON.stringify(payload || {}) });
}
function fileToB64(file) {
  return new Promise((resolve, reject) => {
    const fr = new FileReader();
    fr.onload = () => resolve(String(fr.result).split(",")[1] || "");
    fr.onerror = reject;
    fr.readAsDataURL(file);
  });
}
async function docPayload(fileEl, textEl, b64Key, textKey) {
  const f = $(fileEl).files[0];
  const out = {};
  if (f) out[b64Key] = await fileToB64(f);
  else out[textKey] = $(textEl).value;
  return out;
}
function render(view) {
  if (view && view.id) currentId = view.id;
  const lines = [];
  lines.push("installation: " + (view.id || "-"));
  lines.push("property_ref: " + (view.property_ref || "-"));
  lines.push("current owner: " + (view.owner_pubkey || "-"));
  lines.push("anchor: " + (view.anchor_label || "not anchored"));
  for (const w of view.warranties || []) {
    lines.push("warranty " + w.warranty_id + " [" + w.category + "] status=" +
      w.status + " transferable=" + w.transferable +
      " terms_sha256=" + w.coverage_terms_digest);
  }
  (view.transfers || []).forEach((t, i) => {
    lines.push("transfer " + (i + 1) + ": " + t.from_pubkey + " -> " +
      t.to_pubkey + " @ " + t.sale_unix);
  });
  if (view.record) {
    lines.push("record file_sha256: " + view.record.file_sha256);
    lines.push("record commitment: " + view.record.commitment);
    lines.push("record op_return: " + view.record.op_return_hex);
  }
  if (view.anchor_status === "unbroadcast") {
    lines.push("broadcast: NOT broadcast — the node has not accepted this transaction yet.");
  }
  if (view.anchor_last_broadcast_error) {
    lines.push("last broadcast error: " + view.anchor_last_broadcast_error);
  }
  if (view.verification) lines.push("verification: " + JSON.stringify(view.verification));
  $("out-state").textContent = lines.join("\n");
  const a = view.anchor_payload;
  $("out-anchor").textContent = a
    ? ("DCAN anchor payload:\n" + JSON.stringify(a, null, 2) +
       "\nanchor txid: " + (view.anchor_txid || "-") +
       "\nrecord commitment: " + (view.record_commitment || "-") +
       "\nanchor binding: " + (view.anchor_binding || "-"))
    : "No anchor payload yet.";
  const status = view.anchor_status || (view.anchored ? "confirmed" : "not anchored");
  $("anchor-state").textContent = view.anchor_label || status;
  $("anchor-state").className = "outcome " + (status === "confirmed" ? "ok" : "err");
  if (view.anchor_covers) $("anchor-covers").textContent = view.anchor_covers;
  const bc = $("btn-anchor-broadcast");
  if (bc) {
    bc.disabled = !view.signet_enabled;
    bc.textContent = view.signet_enabled ? "Anchor to Signet"
      : "Anchor to Signet (disabled: operator did not enable Signet RPC)";
  }
}

async function boot() {
  const d = await api("/api/bootstrap");
  token = d.token || "";
  const list = d.installations || [];
  if (list.length) render(list[list.length - 1]);
  else $("out-state").textContent = "No installations yet. Create one above.";
}

$("btn-create").addEventListener("click", async () => {
  try {
    const p = await docPayload("record-file", "record-text", "doc_b64", "record_text");
    p.property_ref = $("prop-ref").value.trim();
    const v = await post("/api/installations", p);
    $("out-create").textContent = "Created installation " + v.id +
      " for " + v.property_ref + "\nowner: " + v.owner_pubkey;
    render(v);
  } catch (e) { $("out-create").textContent = "Error: " + e.message; }
});

$("btn-warranty").addEventListener("click", async () => {
  try {
    if (!currentId) throw new Error("create an installation first");
    const p = await docPayload("terms-file", "terms-text", "terms_b64", "terms_text");
    p.warranty_id = $("w-id").value.trim();
    p.category = $("w-cat").value.trim();
    p.transferable = $("w-transferable").checked;
    const v = await post("/api/installations/" + currentId + "/warranty", p);
    $("out-warranty").textContent = "Issued warranty " + p.warranty_id +
      " (terms SHA-256 linked in passport).";
    render(v);
  } catch (e) { $("out-warranty").textContent = "Error: " + e.message; }
});

$("btn-transfer").addEventListener("click", async () => {
  try {
    if (!currentId) throw new Error("create an installation first");
    const v = await post("/api/installations/" + currentId + "/transfer", {});
    const r = v.transfer_result || {};
    $("out-transfer").textContent = "Transferred: " + (r.transferred ?? "?") +
      " kept active, " + (r.voided ?? "?") + " voided.\nNew owner: " + v.owner_pubkey;
    render(v);
  } catch (e) { $("out-transfer").textContent = "Error: " + e.message; }
});

$("btn-verify").addEventListener("click", async () => {
  const out = $("out-verify");
  try {
    if (!currentId) throw new Error("create an installation first");
    const v = await post("/api/installations/" + currentId + "/verify", {});
    out.textContent = "VERIFIED: " + JSON.stringify(v.verification);
    out.className = "outcome ok";
    render(v);
  } catch (e) { out.textContent = "FAILED: " + e.message; out.className = "outcome err"; }
});

$("btn-anchor-broadcast").addEventListener("click", async () => {
  const out = $("out-anchor-broadcast");
  try {
    if (!currentId) throw new Error("create an installation first");
    const v = await post("/api/installations/" + currentId + "/anchor", {});
    const bc = v.anchor_broadcast || "";
    out.textContent = (bc || v.anchor_status || "") +
      (v.anchor_txid ? " txid: " + v.anchor_txid : "") +
      (v.anchor_last_broadcast_error && !bc.includes(v.anchor_last_broadcast_error)
        ? " error: " + v.anchor_last_broadcast_error : "");
    // Only an accepted broadcast (or an already-confirmed anchor) is a
    // success; FAILED/UNKNOWN/unbroadcast outcomes are shown as errors.
    const ok = bc === "BROADCAST" || bc === "ALREADY KNOWN" ||
      bc === "ALREADY CONFIRMED" || v.anchor_status === "confirmed";
    out.className = "outcome " + (ok ? "ok" : "err");
    render(v);
  } catch (e) { out.textContent = "Error: " + e.message; out.className = "outcome err"; }
});

$("btn-anchor-status").addEventListener("click", async () => {
  const out = $("out-anchor-broadcast");
  try {
    if (!currentId) throw new Error("create an installation first");
    const v = await post("/api/installations/" + currentId + "/anchor-status", {});
    out.textContent = (v.anchor_check || v.anchor_status || "") +
      (v.anchor_txid ? " txid: " + v.anchor_txid : "");
    out.className = "outcome " + (v.anchor_check === "MATCH" ? "ok" : "err");
    render(v);
  } catch (e) { out.textContent = "Error: " + e.message; out.className = "outcome err"; }
});

$("btn-anchor").addEventListener("click", async () => {
  const out = $("out-anchor-check");
  try {
    if (!currentId) throw new Error("create an installation first");
    const v = await post("/api/installations/" + currentId + "/anchor-check",
      { txid: $("anchor-txid").value.trim() });
    out.textContent = v.anchor_check || "";
    out.className = "outcome " + (v.anchor_check === "MATCH" ? "ok" : "err");
    render(v);
  } catch (e) { out.textContent = "Error: " + e.message; out.className = "outcome err"; }
});

boot().catch((e) => { $("out-state").textContent = "Error: " + e.message; });
