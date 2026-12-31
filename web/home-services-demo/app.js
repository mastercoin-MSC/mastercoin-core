/* Mastercoin home-services demo page logic. No signing, no broadcasting. */
"use strict";
const $ = (id) => document.getElementById(id);
const API = "https://signet-api.mastercoin.org";
let lastCommit = null;

async function fileSha256(file) {
  const buf = await file.arrayBuffer();
  const digest = await crypto.subtle.digest("SHA-256", buf);
  return new Uint8Array(digest);
}
function randomSalt() { const s = new Uint8Array(32); crypto.getRandomValues(s); return s; }

$("btn-commit").addEventListener("click", async () => {
  const f = $("commit-file").files[0];
  if (!f) { $("out-commit").textContent = "BAD INPUT: pick a file first."; return; }
  const fh = await fileSha256(f);
  const salt = randomSalt();
  const c = DocVault.commitFor(fh, salt, 1);
  lastCommit = { v: 1, network: "signet", file_sha256: c.file_sha256,
    salt_hex: c.salt_hex, anchor_txid: "", op_return_hex: c.op_return_hex };
  $("out-commit").textContent =
    `file_sha256: ${c.file_sha256}\nsalt_hex: ${c.salt_hex}\ncommitment: ${c.commitment}\n` +
    `merkle_root: ${c.merkle_root}\nprofile_digest: ${c.profile_digest}\n` +
    `OP_RETURN hex: ${c.op_return_hex}\n` +
    `mastercoin-tx build-ductor-anchor ${c.build_args} --utxo <txid:vout:sats:p2wpkh:WIF> --change <address> --rate <sat/vB>`;
  $("btn-receipt").disabled = false;
});

$("btn-receipt").addEventListener("click", () => {
  if (!lastCommit) return;
  const blob = new Blob([JSON.stringify(lastCommit, null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob); a.download = "doc-vault-receipt.json"; a.click();
  URL.revokeObjectURL(a.href);
});

$("verify-receipt").addEventListener("change", async () => {
  const f = $("verify-receipt").files[0]; if (!f) return;
  try {
    const r = JSON.parse(await f.text());
    if (r.salt_hex) $("verify-salt").value = r.salt_hex;
    if (r.anchor_txid) $("verify-txid").value = r.anchor_txid;
  } catch { $("out-verify").textContent = "BAD INPUT: receipt is not valid JSON."; }
});

function scriptsFromApiTx(d) {
  // Tolerant extraction: raw hex, per-output script hex, or omni payloads.
  const raw = d.raw_hex || d.raw_tx_hex || d.hex;
  if (raw) { try { return DocVault.txOutputScripts(DocVault.hexToBytes(raw)); } catch { /* fall through */ } }
  const scripts = [];
  for (const o of d.outputs || d.vout || []) {
    const hex = o.script_hex || o.scriptpubkey_hex || (o.scriptPubKey && o.scriptPubKey.hex) || o.hex;
    if (hex) { try { scripts.push(DocVault.hexToBytes(hex)); } catch { /* skip */ } }
  }
  if (!scripts.length && d.mastercoin && d.mastercoin.omni_class_c_payloads) {
    for (const p of d.mastercoin.omni_class_c_payloads) {
      const payloadHex = typeof p === "string" ? p : (p.payload_hex || p.hex);
      if (payloadHex) {
        try {
          const payload = DocVault.hexToBytes(payloadHex);
          const omni = payload.length >= 4 && payload[0] === 0 && payload[1] === 0 ? payload : payload;
          scripts.push(DocVault.wrapClassC(omni.subarray(4)));
        } catch { /* skip */ }
      }
    }
  }
  return scripts;
}

$("btn-verify").addEventListener("click", async () => {
  const out = $("out-verify"); const link = $("out-verify-link"); link.innerHTML = "";
  const txid = $("verify-txid").value.trim().toLowerCase();
  const f = $("verify-file").files[0];
  const saltHex = $("verify-salt").value.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(txid) || !f || !/^[0-9a-f]{64}$/.test(saltHex)) {
    out.textContent = "BAD INPUT: need a 64-hex txid, a file, and a 64-hex salt."; return;
  }
  link.innerHTML = `<a href="https://mempool.space/signet/tx/${txid}" target="_blank" rel="noopener">View on mempool.space (Signet)</a>`;
  let resp;
  try { resp = await fetch(`${API}/tx/${encodeURIComponent(txid)}`); }
  catch { out.textContent = "TX NOT FOUND: Signet API unreachable."; return; }
  if (resp.status === 404) { out.textContent = "TX NOT FOUND"; return; }
  if (!resp.ok) { out.textContent = "TX NOT FOUND"; return; }
  let d; try { d = await resp.json(); } catch { out.textContent = "BAD INPUT: API returned non-JSON."; return; }
  let anchor = null;
  try {
    for (const s of scriptsFromApiTx(d)) { anchor = DocVault.anchorFromScript(s); if (anchor) break; }
  } catch { out.textContent = "NOT AN ANCHOR"; return; }
  if (!anchor) { out.textContent = "NOT AN ANCHOR"; return; }
  const fh = await fileSha256(f);
  let salt; try { salt = DocVault.hexToBytes(saltHex); } catch { out.textContent = "BAD INPUT"; return; }
  const confirmations = Number(d.confirmations || 0);
  out.textContent = DocVault.verifyAnchor(anchor, fh, salt, confirmations);
  out.className = "outcome " + (out.textContent === "MATCH" ? "ok" : "err");
});
