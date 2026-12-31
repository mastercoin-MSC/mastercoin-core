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
  } catch { const o=$("out-verify"); o.textContent = "BAD INPUT: receipt is not valid JSON."; o.className = "outcome err"; }
});

// Parsing lives in docvault.js (DocVault.scriptsFromApiTx /
// DocVault.anchorFromApiTx) so Node tests exercise the same code.

$("btn-verify").addEventListener("click", async () => {
  const out = $("out-verify"); const link = $("out-verify-link"); link.innerHTML = ""; out.className = "outcome err";
  const txid = $("verify-txid").value.trim().toLowerCase();
  const f = $("verify-file").files[0];
  const saltHex = $("verify-salt").value.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(txid) || !f || !/^[0-9a-f]{64}$/.test(saltHex)) {
    out.textContent = "BAD INPUT: need a 64-hex txid, a file, and a 64-hex salt."; out.className = "outcome err"; return;
  }
  link.innerHTML = `<a href="https://mempool.space/signet/tx/${txid}" target="_blank" rel="noopener">View on mempool.space (Signet)</a>`;
  let resp;
  try { resp = await fetch(`${API}/tx/${encodeURIComponent(txid)}`); }
  catch { out.textContent = "TX NOT FOUND: Signet API unreachable."; out.className = "outcome err"; return; }
  if (resp.status === 404) { out.textContent = "TX NOT FOUND"; out.className = "outcome err"; return; }
  if (!resp.ok) { out.textContent = "TX NOT FOUND"; out.className = "outcome err"; return; }
  let d; try { d = await resp.json(); } catch { out.textContent = "BAD INPUT: API returned non-JSON."; out.className = "outcome err"; return; }
  let anchor = null;
  try { anchor = DocVault.anchorFromApiTx(d); } catch { anchor = null; }
  if (!anchor) { out.textContent = "NOT AN ANCHOR"; out.className = "outcome err"; return; }
  const fh = await fileSha256(f);
  let salt; try { salt = DocVault.hexToBytes(saltHex); } catch { out.textContent = "BAD INPUT"; out.className = "outcome err"; return; }
  const confirmations = (typeof d.confirmations === "number" && Number.isFinite(d.confirmations)) ? d.confirmations : 0;
  out.textContent = DocVault.verifyAnchor(anchor, fh, salt, confirmations);
  out.className = "outcome " + (out.textContent === "MATCH" ? "ok" : "err");
});
