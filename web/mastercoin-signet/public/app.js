"use strict";

(() => {
  const API = "https://signet-api.mastercoin.org";
  const THEME_KEY = "mc_signet_theme";

  let currentTarget = "";

  const escapeHtml = (value) =>
    String(value == null ? "" : value).replace(/[&<>"']/g, (ch) => ({
      "&": "&amp;",
      "<": "&lt;",
      ">": "&gt;",
      '"': "&quot;",
      "'": "&#39;",
    }[ch]));

  const fmtNum = (n) => {
    if (n == null || Number.isNaN(Number(n))) return "—";
    return Number(n).toLocaleString("en-US");
  };

  const fmtSats = (sats) => {
    if (sats == null || Number.isNaN(Number(sats))) return "—";
    const num = Number(sats);
    const btc = (num / 1e8).toFixed(8);
    return `${num.toLocaleString("en-US")} sats (${btc} sBTC)`;
  };

  const fmtBytes = (b) => {
    if (b == null || Number.isNaN(Number(b))) return "—";
    const n = Number(b);
    if (n >= 1024) return `${(n / 1024).toFixed(1)} KB (${n.toLocaleString("en-US")} B)`;
    return `${n.toLocaleString("en-US")} B`;
  };

  const fmtTime = (unixSec) => {
    if (!unixSec) return "Unconfirmed";
    const d = new Date(Number(unixSec) * 1000);
    return Number.isNaN(d.getTime()) ? String(unixSec) : d.toISOString().replace("T", " ").replace(".000Z", " UTC");
  };

  const shortHash = (h, head = 12, tail = 10) => {
    const s = String(h || "");
    if (s.length <= head + tail + 3) return s;
    return `${s.slice(0, head)}…${s.slice(-tail)}`;
  };

  const txLink = (txid, shorten = false) =>
    `<a class="mono-link" href="#/tx/${escapeHtml(txid)}">${escapeHtml(shorten ? shortHash(txid, 10, 8) : txid)}</a>`;

  const addrLink = (addr, shorten = false) =>
    `<a class="mono-link" href="#/address/${escapeHtml(addr)}">${escapeHtml(shorten ? shortHash(addr, 12, 8) : addr)}</a>`;

  const copyBtn = (value, label = "Copy", light = false) =>
    `<button type="button" class="${light ? "copy-btn-light" : "copy-btn"}" data-copy="${escapeHtml(value)}">${escapeHtml(label)}</button>`;

  async function apiGet(path) {
    const resp = await fetch(`${API}${path}`, { headers: { Accept: "application/json" } });
    let data;
    try {
      data = await resp.json();
    } catch {
      data = { error: `Invalid JSON response (HTTP ${resp.status})` };
    }
    return { ok: resp.ok, status: resp.status, data };
  }

  /* Theme management (exact parity with mastercoin.org) */
  function initTheme() {
    const saved = (() => {
      try {
        return localStorage.getItem(THEME_KEY);
      } catch {
        return null;
      }
    })();
    const prefersDark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
    const initial = saved || (prefersDark ? "dark" : "light");
    document.documentElement.setAttribute("data-theme", initial);

    const btn = document.getElementById("btn-theme");
    if (btn) {
      btn.addEventListener("click", () => {
        const cur = document.documentElement.getAttribute("data-theme") || "light";
        const next = cur === "dark" ? "light" : "dark";
        document.documentElement.setAttribute("data-theme", next);
        try {
          localStorage.setItem(THEME_KEY, next);
        } catch {
          /* ignore storage errors */
        }
      });
    }
  }

  /* Global click delegation for Copy buttons */
  document.addEventListener("click", async (ev) => {
    const btn = ev.target.closest("[data-copy]");
    if (!btn) return;
    ev.preventDefault();
    ev.stopPropagation();
    const text = btn.getAttribute("data-copy") || "";
    const orig = btn.textContent;
    try {
      await navigator.clipboard.writeText(text);
      btn.textContent = "Copied";
      setTimeout(() => {
        btn.textContent = orig;
      }, 1400);
    } catch {
      btn.textContent = "Failed";
      setTimeout(() => {
        btn.textContent = orig;
      }, 1400);
    }
  });

  function updateSearchKind() {
    const input = document.getElementById("q");
    const kind = document.getElementById("q-kind");
    if (!input || !kind) return;
    const v = input.value.trim();
    if (!v) {
      kind.textContent = "";
      kind.classList.remove("visible");
      return;
    }
    if (/^[0-9a-fA-F]{64}$/.test(v)) {
      kind.textContent = "TXID";
      kind.classList.add("visible");
    } else if (/^[a-zA-Z0-9]{20,90}$/.test(v)) {
      kind.textContent = "Address";
      kind.classList.add("visible");
    } else {
      kind.textContent = "Query";
      kind.classList.add("visible");
    }
  }

  function highlightActiveFeatured() {
    document.querySelectorAll(".tx-row[data-target]").forEach((el) => {
      el.classList.toggle("active", el.getAttribute("data-target") === currentTarget);
    });
  }

  function renderSummary(d) {
    const mc = d.mastercoin_core || {};
    const sp = d.shielded_pool || {};
    const byMode = sp.applied_by_mode || {};
    const supplyMsc = (sp.shielded_supply_by_property || {})["1"] || "0";

    const modeBadges = Object.keys(byMode).length
      ? Object.entries(byMode)
          .map(([k, v]) => `<span class="badge badge-brand">${escapeHtml(k)}: ${escapeHtml(v)}</span>`)
          .join("")
      : `<span class="badge">No applied modes yet</span>`;

    const behind = mc.blocks_behind_tip;
    const syncBadge = mc.available
      ? mc.synced || behind <= 0
        ? `<span class="badge badge-ok">At Signet tip</span>`
        : `<span class="badge badge-warn">${fmtNum(behind)} behind tip</span>`
      : `<span class="badge badge-err">Offline</span>`;

    const statsEl = document.getElementById("stats");
    if (statsEl) {
      statsEl.innerHTML = `
        <div class="stat-card">
          <div class="stat-label">Public Signet Tip</div>
          <div class="stat-value mono">${fmtNum(d.tip_height)}</div>
          <div class="stat-sub">
            <span class="mono">${escapeHtml(shortHash(d.tip_hash || "", 10, 8))}</span>
            ${d.tip_hash ? copyBtn(d.tip_hash, "Copy", true) : ""}
          </div>
        </div>
        <div class="stat-card">
          <div class="stat-label">Mastercoin Core #767</div>
          <div class="stat-value mono">${mc.available ? fmtNum(mc.blocks) : "Offline"}</div>
          <div class="stat-sub">${syncBadge}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">Shielded Pool Transfers</div>
          <div class="stat-value mono">${fmtNum(sp.applied_total)}</div>
          <div class="stat-sub">${modeBadges}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">Shielded Supply (MSC #1)</div>
          <div class="stat-value mono">${escapeHtml(supplyMsc)} <span style="font-size:0.85rem;font-weight:600;color:var(--muted)">MSC</span></div>
          <div class="stat-sub"><span class="badge">Property #1 Turnstile</span></div>
        </div>
      `;
    }

    const f = d.featured || {};
    const shielded = f.shielded || [];
    const qsb = f.qsb || [];
    const addresses = f.addresses || [];

    // Order shielded lifecycle logically (Funding -> Shield -> Transfer -> Unshield) when blocks are present
    const orderedShielded = [...shielded].sort((a, b) => (a.block || 0) - (b.block || 0));

    const shieldedRows = orderedShielded
      .map(
        (x, idx) => `
          <a class="tx-row" href="#/tx/${escapeHtml(x.txid)}" data-target="${escapeHtml(x.txid)}">
            <div class="tx-row-left">
              <span class="step-num">${idx + 1}</span>
              <div>
                <div class="tx-row-title">${escapeHtml(x.label)}</div>
                <div class="tx-row-hash">${escapeHtml(shortHash(x.txid, 16, 12))}</div>
              </div>
            </div>
            <div class="tx-row-right">
              <span class="badge badge-brand">Block ${fmtNum(x.block)}</span>
            </div>
          </a>`
      )
      .join("");

    const qsbRows = qsb
      .map(
        (x) => `
          <a class="tx-row" href="#/tx/${escapeHtml(x.txid)}" data-target="${escapeHtml(x.txid)}">
            <div class="tx-row-left">
              <span class="step-num">PQ</span>
              <div>
                <div class="tx-row-title">${escapeHtml(x.label)}</div>
                <div class="tx-row-hash">${escapeHtml(shortHash(x.txid, 16, 12))}</div>
              </div>
            </div>
            <div class="tx-row-right">
              <span class="badge badge-ok">Block ${fmtNum(x.block)}</span>
            </div>
          </a>`
      )
      .join("");

    const addrRows = addresses
      .map(
        (x) => `
          <a class="tx-row" href="#/address/${escapeHtml(x.address)}" data-target="${escapeHtml(x.address)}">
            <div class="tx-row-left">
              <span class="step-num">@</span>
              <div>
                <div class="tx-row-title">${escapeHtml(x.label)}</div>
                <div class="tx-row-hash">${escapeHtml(x.address)}</div>
              </div>
            </div>
            <div class="tx-row-right">
              <span class="badge">Address</span>
            </div>
          </a>`
      )
      .join("");

    const DOCS_BASE = "https://github.com/mastercoin-MSC/mastercoin-core/blob/main/doc/mastercoin";
    const renderDocFoot = (links) => `
      <div class="sheet-foot" aria-label="GitHub documentation references">
        <span class="doc-links-label">Specs &amp; Docs:</span>
        <div class="doc-links">
          ${links
            .map(
              (l) =>
                `<a class="doc-link-pill" href="${DOCS_BASE}/${escapeHtml(l.file)}" target="_blank" rel="noopener noreferrer">${escapeHtml(l.label)} <span aria-hidden="true">&#8599;</span></a>`
            )
            .join("")}
        </div>
      </div>`;

    const shieldedDocs = [
      { label: "Privacy Foundation", file: "PRIVACY-FOUNDATION.md" },
      { label: "STARK Transfer Spec", file: "STARK-PRIVATE-TRANSFER-SPEC.md" },
      { label: "Review Packet #299", file: "CRYPTOGRAPHER-REVIEW-PACKET-299.md" },
      { label: "Class C Spec", file: "MASTERCOIN-SPEC.md" },
    ];

    const qsbDocs = [
      { label: "PQSB Rehearsal #65", file: "PQSB-SIGNET-REHEARSAL-65.md" },
      { label: "PQSB-SegWit Design", file: "PQSB-SEGWIT-DESIGN.md" },
      { label: "QSB Adoption", file: "QSB-ADOPTION.md" },
      { label: "Signet Playbook", file: "SIGNET-QSB-PRIVACY-PLAYBOOK.md" },
      { label: "Try PQ on Signet", file: "SIGNET-PQ-TRY-IT.md" },
    ];

    const featuredEl = document.getElementById("featured-grid");
    if (featuredEl) {
      featuredEl.innerHTML = `
        <div class="sheet" style="margin-bottom:0">
          <div class="sheet-head">
            <h3 class="sheet-title">#767 Plonky3 STARK Shielded MSC Lifecycle</h3>
            <span class="badge badge-brand">Public Signet</span>
          </div>
          <div class="sheet-body">
            <div class="timeline">${shieldedRows || '<p class="section-sub">No featured shielded transactions returned.</p>'}</div>
          </div>
          ${renderDocFoot(shieldedDocs)}
        </div>
        <div class="sheet" style="margin-bottom:0">
          <div class="sheet-head">
            <h3 class="sheet-title">QSB (PQSB-SegWit) &amp; Test Addresses</h3>
            <span class="badge badge-ok">Hash-Based PQ</span>
          </div>
          <div class="sheet-body">
            <div class="timeline">
              ${qsbRows}
              ${addrRows}
            </div>
          </div>
          ${renderDocFoot(qsbDocs)}
        </div>
      `;
    }

    // Quick-inspect chips under search bar
    const chipsEl = document.getElementById("quick-chips");
    if (chipsEl) {
      const chips = [];
      if (orderedShielded[1]) chips.push({ label: "Shield 0.10 MSC", hash: `#/tx/${orderedShielded[1].txid}` });
      if (orderedShielded[2]) chips.push({ label: "Private Transfer", hash: `#/tx/${orderedShielded[2].txid}` });
      if (orderedShielded[3]) chips.push({ label: "Unshield 0.06 MSC", hash: `#/tx/${orderedShielded[3].txid}` });
      if (qsb[0]) chips.push({ label: "PQSB-SegWit Spend", hash: `#/tx/${qsb[0].txid}` });
      if (addresses[0]) chips.push({ label: "Bernardo's QSB Address", hash: `#/address/${addresses[0].address}` });

      chipsEl.innerHTML =
        `<span>Quick inspect:</span>` +
        chips
          .map(
            (c) =>
              `<button type="button" class="hint-chip" data-nav="${escapeHtml(c.hash)}">${escapeHtml(c.label)}</button>`
          )
          .join("");

      chipsEl.querySelectorAll("[data-nav]").forEach((btn) => {
        btn.addEventListener("click", () => {
          location.hash = btn.getAttribute("data-nav");
        });
      });
    }

    const updatedEl = document.getElementById("last-updated");
    if (updatedEl) {
      updatedEl.textContent = `Updated ${new Date().toISOString().slice(11, 19)} UTC · auto-refreshes every 60s`;
    }

    highlightActiveFeatured();
  }

  async function loadSummary() {
    try {
      const { ok, data } = await apiGet("/summary");
      if (ok && data) renderSummary(data);
    } catch {
      /* retain last rendered telemetry on transient fetch error */
    }
  }

  function renderKvGrid(items) {
    return `<div class="kv-grid">${items
      .filter(([, v]) => v !== undefined && v !== null && v !== "")
      .map(
        ([k, v]) => `
        <div class="kv-item">
          <div class="kv-key">${escapeHtml(k)}</div>
          <div class="kv-val mono">${v}</div>
        </div>`
      )
      .join("")}</div>`;
  }

  function renderMcptCard(carrier, summaryText) {
    const verdict = carrier.consensus_verdict || (carrier.canonical ? "CANONICAL" : "UNKNOWN");
    const verdictClass = /applied|valid|canonical/i.test(String(verdict)) ? "badge-ok" : "badge-warn";
    const digests = [];
    if (carrier.merkle_root) digests.push(["Merkle Root", carrier.merkle_root]);
    (carrier.nullifiers || []).forEach((nf, i) => digests.push([`Nullifier #${i}`, nf]));
    (carrier.new_commitments || []).forEach((cm, i) => digests.push([`Commitment #${i}`, cm]));

    return `
      <div class="sheet">
        <div class="sheet-head">
          <h3 class="sheet-title">Mastercoin Shielded Layer (Plonky3 STARK MCPT)</h3>
          <span class="badge ${verdictClass}">${escapeHtml(verdict)}</span>
        </div>
        <div class="sheet-body">
          ${summaryText ? `<p style="margin:0 0 14px;color:var(--muted)">${escapeHtml(summaryText)}</p>` : ""}
          ${renderKvGrid([
            ["Mode", escapeHtml(carrier.mode_name || carrier.mode)],
            ["Property ID", `#${escapeHtml(carrier.property)}`],
            ["Turnstile Delta", `${escapeHtml(carrier.delta || "0")} MSC`],
            ["Wire Payload", escapeHtml(fmtBytes(carrier.wire_bytes))],
            ["Tapscript Slices", fmtNum(carrier.slices)],
            ["Tapscript Leaf", escapeHtml(fmtBytes(carrier.leaf_bytes))],
            ["Canonical Encoding", carrier.canonical ? '<span class="badge badge-ok">Yes</span>' : '<span class="badge badge-err">No</span>'],
            ["Network / Version", `${escapeHtml(carrier.network || "signet")} · v${escapeHtml(carrier.version ?? 1)}`],
          ])}
          ${
            digests.length
              ? `<div class="layer-list">${digests
                  .map(
                    ([tag, val]) => `
                    <div class="digest-row">
                      <span><span class="digest-tag">${escapeHtml(tag)}</span> &nbsp; ${escapeHtml(val)}</span>
                      ${copyBtn(val, "Copy", true)}
                    </div>`
                  )
                  .join("")}</div>`
              : ""
          }
        </div>
      </div>
    `;
  }

  async function showTx(txid) {
    currentTarget = txid;
    highlightActiveFeatured();
    const out = document.getElementById("out");
    const qInput = document.getElementById("q");
    if (qInput) {
      qInput.value = txid;
      updateSearchKind();
    }
    out.innerHTML = `<div class="status-card"><span class="spinner"></span><span>Verifying transaction <code class="mono">${escapeHtml(shortHash(txid))}</code> against local Signet node&hellip;</span></div>`;

    const { ok, data: d } = await apiGet(`/tx/${encodeURIComponent(txid)}`);
    if (!ok) {
      out.innerHTML = `<div class="status-card error"><strong>Transaction lookup failed:</strong> ${escapeHtml(d.error || "Not found on public Signet")}</div>`;
      return;
    }

    const mc = d.mastercoin || {};
    const confs = Number(d.confirmations || 0);
    const confBadge = confs > 0
      ? `<span class="badge badge-ok">${fmtNum(confs)} confirmation${confs === 1 ? "" : "s"}</span>`
      : `<span class="badge badge-warn">Unconfirmed (mempool)</span>`;

    const carrier =
      mc.shielded_mcpt_carrier ||
      ((d.input_script_analysis || []).find((x) => x.mcpt_carrier) || {}).mcpt_carrier ||
      null;

    let html = `
      <div class="sheet">
        <div class="sheet-head">
          <h2 class="sheet-title">Verified Signet Transaction</h2>
          <div style="display:flex;flex-wrap:wrap;align-items:center;gap:8px">
            ${confBadge}
            ${d.cross_check ? `<a class="btn btn-secondary btn-sm" target="_blank" rel="noopener" href="${escapeHtml(d.cross_check)}">Cross-check on mempool.space &nearr;</a>` : ""}
          </div>
        </div>
        <div class="sheet-body">
          <div class="hash-bar">
            <span>${escapeHtml(d.txid)}</span>
            ${copyBtn(d.txid, "Copy TXID")}
          </div>
          ${renderKvGrid([
            ["Block Height", d.block_height != null ? fmtNum(d.block_height) : "Mempool"],
            ["Block Time", escapeHtml(fmtTime(d.blocktime))],
            ["Fee", d.fee_sats != null ? escapeHtml(`${fmtNum(d.fee_sats)} sats`) : "—"],
            ["Weight / vSize", `${fmtNum(d.weight)} WU (${fmtNum(d.vsize)} vB)`],
            ["Raw Size", escapeHtml(fmtBytes(d.size))],
            ["Version / Locktime", `v${escapeHtml(d.version)} · ${fmtNum(d.locktime)}`],
            ["Signet Tip", fmtNum(d.tip_height)],
            ["Source", escapeHtml(d.source || "local Signet node")],
          ])}
        </div>
      </div>
    `;

    if (carrier) {
      html += renderMcptCard(carrier, mc.summary);
    } else if (mc.omni_gettransaction || (mc.omni_class_c_payloads || []).length || mc.summary) {
      const omni = mc.omni_gettransaction;
      html += `
        <div class="sheet">
          <div class="sheet-head">
            <h3 class="sheet-title">Mastercoin / Omni Layer Decoding</h3>
            ${omni ? `<span class="badge ${omni.valid ? "badge-ok" : "badge-err"}">${omni.valid ? "Valid" : "Invalid"}</span>` : `<span class="badge">L1 Only</span>`}
          </div>
          <div class="sheet-body">
            ${mc.summary ? `<p style="margin:0 0 14px;color:var(--muted)">${escapeHtml(mc.summary)}</p>` : ""}
            ${
              omni
                ? renderKvGrid([
                    ["Type", escapeHtml(omni.type)],
                    ["Property", `#${escapeHtml(omni.propertyid)}`],
                    ["Amount", escapeHtml(omni.amount)],
                    ["Confirmations", fmtNum(omni.confirmations)],
                    ["Sender", omni.sendingaddress ? addrLink(omni.sendingaddress, true) : "—"],
                    ["Recipient", omni.referenceaddress ? addrLink(omni.referenceaddress, true) : "—"],
                  ])
                : ""
            }
            ${(mc.omni_class_c_payloads || []).length ? `<pre class="code-block" style="margin-top:12px;border-radius:10px">${escapeHtml(JSON.stringify(mc.omni_class_c_payloads, null, 2))}</pre>` : ""}
          </div>
        </div>
      `;
    }

    if (d.pqsb) {
      html += `
        <div class="sheet">
          <div class="sheet-head">
            <h3 class="sheet-title">PQSB-SegWit Post-Quantum Hash Witness</h3>
            <span class="badge badge-ok">Hash-Based PQ Detected</span>
          </div>
          <div class="sheet-body">
            <pre class="code-block" style="border-radius:10px">${escapeHtml(JSON.stringify(d.pqsb.detail || d.pqsb, null, 2))}</pre>
          </div>
        </div>
      `;
    }

    const inputRows = (d.inputs || [])
      .map(
        (i) => `
        <tr>
          <td class="mono">${escapeHtml(i.n ?? "")}</td>
          <td>${i.coinbase ? '<span class="badge">coinbase</span>' : `${txLink(i.txid, true)}<span class="mono">:${escapeHtml(i.vout)}</span>`}</td>
          <td>${i.address ? addrLink(i.address, true) : '<span class="section-sub">—</span>'}</td>
          <td><span class="badge">${escapeHtml(i.type || "script")}</span></td>
          <td class="mono">${i.value_sats != null ? fmtNum(i.value_sats) : "—"}</td>
          <td class="mono">${(i.witness_item_bytes || []).length ? `${i.witness_item_bytes.length} items (${fmtBytes(i.witness_item_bytes.reduce((a, b) => a + b, 0))})` : "—"}</td>
        </tr>`
      )
      .join("");

    const outputRows = (d.outputs || [])
      .map(
        (o) => `
        <tr>
          <td class="mono">${escapeHtml(o.n)}</td>
          <td class="mono">${escapeHtml(fmtSats(o.value_sats))}</td>
          <td><span class="badge">${escapeHtml(o.type || "script")}</span></td>
          <td>${o.address ? addrLink(o.address) : '<span class="section-sub">Non-address / OP_RETURN</span>'}</td>
        </tr>`
      )
      .join("");

    html += `
      <div class="sheet">
        <div class="sheet-head">
          <h3 class="sheet-title">Inputs (${(d.inputs || []).length}) &amp; Outputs (${(d.outputs || []).length})</h3>
        </div>
        <div class="sheet-body">
          <div class="kv-key" style="margin-bottom:8px">Inputs</div>
          <div class="table-wrap" style="margin-bottom:20px">
            <table>
              <thead><tr><th>#</th><th>Prevout</th><th>Address</th><th>Type</th><th>Sats</th><th>Witness</th></tr></thead>
              <tbody>${inputRows}</tbody>
            </table>
          </div>
          <div class="kv-key" style="margin-bottom:8px">Outputs</div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>#</th><th>Value</th><th>Type</th><th>Address</th></tr></thead>
              <tbody>${outputRows}</tbody>
            </table>
          </div>
        </div>
      </div>

      <details class="json-box">
        <summary>
          <span>Full Verifier JSON Payload</span>
          ${copyBtn(JSON.stringify(d, null, 2), "Copy JSON", true)}
        </summary>
        <pre class="code-block">${escapeHtml(JSON.stringify(d, null, 2))}</pre>
      </details>
    `;

    out.innerHTML = html;
    out.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  async function showAddress(addr) {
    currentTarget = addr;
    highlightActiveFeatured();
    const out = document.getElementById("out");
    const qInput = document.getElementById("q");
    if (qInput) {
      qInput.value = addr;
      updateSearchKind();
    }
    out.innerHTML = `<div class="status-card"><span class="spinner"></span><span>Inspecting address <code class="mono">${escapeHtml(shortHash(addr))}</code>&hellip;</span></div>`;

    const { ok, data: d } = await apiGet(`/address/${encodeURIComponent(addr)}`);
    if (!ok) {
      out.innerHTML = `<div class="status-card error"><strong>Address lookup failed:</strong> ${escapeHtml(d.error || "Not found on public Signet")}</div>`;
      return;
    }

    const utxoRows = (d.utxos || [])
      .map(
        (u) => `
        <tr>
          <td>${txLink(u.txid, true)}<span class="mono">:${escapeHtml(u.vout)}</span></td>
          <td class="mono">${escapeHtml(fmtSats(u.value_sats))}</td>
          <td>${u.unspent_on_local_node ? '<span class="badge badge-ok">Verified Unspent</span>' : '<span class="badge badge-warn">Spent / Pending</span>'}</td>
        </tr>`
      )
      .join("");

    const txRows = (d.transactions || [])
      .map(
        (t) => `
        <tr>
          <td>${txLink(t.txid, true)}</td>
          <td class="mono">${t.block_height != null ? fmtNum(t.block_height) : "Mempool"}</td>
          <td>${t.block_on_local_node ? '<span class="badge badge-ok">Confirmed</span>' : '<span class="badge">Unverified</span>'}</td>
          <td class="mono">${t.received_sats ? `+${fmtNum(t.received_sats)}` : "0"}</td>
          <td class="mono">${t.spent_sats ? `-${fmtNum(t.spent_sats)}` : "0"}</td>
          <td>${escapeHtml((t.script_notes || []).join(", ") || "—")}</td>
        </tr>`
      )
      .join("");

    let html = `
      <div class="sheet">
        <div class="sheet-head">
          <h2 class="sheet-title">Verified Signet Address</h2>
          ${d.cross_check ? `<a class="btn btn-secondary btn-sm" target="_blank" rel="noopener" href="${escapeHtml(d.cross_check)}">Cross-check on mempool.space &nearr;</a>` : ""}
        </div>
        <div class="sheet-body">
          <div class="hash-bar">
            <span>${escapeHtml(d.address)}</span>
            ${copyBtn(d.address, "Copy Address")}
          </div>
          ${renderKvGrid([
            ["Confirmed Balance", escapeHtml(fmtSats(d.balance_sats))],
            ["Total Received", `${fmtNum(d.received_sats)} sats`],
            ["Total Sent", `${fmtNum(d.spent_sats)} sats`],
            ["Transactions / Tip", `${fmtNum(d.tx_count)} txs · Tip ${fmtNum(d.tip_height)}`],
          ])}
        </div>
      </div>
    `;

    if (d.mastercoin_balances) {
      html += `
        <div class="sheet">
          <div class="sheet-head">
            <h3 class="sheet-title">Mastercoin Layer Balances</h3>
            <span class="badge badge-brand">Omni / MSC</span>
          </div>
          <div class="sheet-body">
            <pre class="code-block" style="border-radius:10px">${escapeHtml(JSON.stringify(d.mastercoin_balances, null, 2))}</pre>
          </div>
        </div>
      `;
    }

    html += `
      <div class="sheet">
        <div class="sheet-head">
          <h3 class="sheet-title">Unspent Outputs (${(d.utxos || []).length}) &amp; Recent History (${(d.transactions || []).length})</h3>
        </div>
        <div class="sheet-body">
          <div class="kv-key" style="margin-bottom:8px">Unspent Outputs (UTXOs)</div>
          <div class="table-wrap" style="margin-bottom:20px">
            <table>
              <thead><tr><th>Outpoint</th><th>Value</th><th>Local Node Verification</th></tr></thead>
              <tbody>${utxoRows || '<tr><td colspan="3" class="section-sub">No unspent outputs</td></tr>'}</tbody>
            </table>
          </div>
          <div class="kv-key" style="margin-bottom:8px">Recent Transactions</div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>TXID</th><th>Block</th><th>Local Node</th><th>Received (sats)</th><th>Spent (sats)</th><th>Notes</th></tr></thead>
              <tbody>${txRows || '<tr><td colspan="6" class="section-sub">No transactions found</td></tr>'}</tbody>
            </table>
          </div>
        </div>
      </div>

      <details class="json-box">
        <summary>
          <span>Full Address JSON Payload</span>
          ${copyBtn(JSON.stringify(d, null, 2), "Copy JSON", true)}
        </summary>
        <pre class="code-block">${escapeHtml(JSON.stringify(d, null, 2))}</pre>
      </details>
    `;

    out.innerHTML = html;
    out.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  function route() {
    const h = location.hash || "";
    let m;
    if ((m = h.match(/^#\/tx\/([0-9a-fA-F]{64})/))) {
      showTx(m[1]);
    } else if ((m = h.match(/^#\/address\/([a-zA-Z0-9]+)/))) {
      showAddress(m[1]);
    } else {
      currentTarget = "";
      highlightActiveFeatured();
      const out = document.getElementById("out");
      if (out) out.innerHTML = "";
    }
  }

  function init() {
    initTheme();

    const form = document.getElementById("search-form");
    const input = document.getElementById("q");
    if (input) {
      input.addEventListener("input", updateSearchKind);
    }
    if (form && input) {
      form.addEventListener("submit", (ev) => {
        ev.preventDefault();
        const v = input.value.trim();
        if (!v) return;
        location.hash = (/^[0-9a-fA-F]{64}$/.test(v) ? "#/tx/" : "#/address/") + v;
      });
    }

    const home = document.getElementById("brand-home");
    if (home) {
      home.addEventListener("click", (ev) => {
        if (location.hash.startsWith("#/")) {
          ev.preventDefault();
          location.hash = "";
        }
      });
    }

    window.addEventListener("hashchange", route);
    loadSummary();
    route();
    setInterval(loadSummary, 60_000);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
