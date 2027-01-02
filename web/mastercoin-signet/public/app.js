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

  const safeHttpsUrl = (u) =>
    typeof u === "string" && /^https:\/\//i.test(u.trim()) ? u.trim() : "";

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
    } else if (/^(?:smsc1|tmsc1|rmsc1|msc1|smscpool1|tmscpool1|rmscpool1|mscpool1)[02-9ac-hj-np-z]{20,}$/i.test(v)) {
      kind.textContent = "Private Address";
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
    const byProp = sp.shielded_supply_by_property || {};
    const supplyMsc = byProp["1"] || "0";
    const extraSupplyBadges = Object.entries(byProp)
      .filter(([pid, val]) => pid !== "1" && Number(val) > 0)
      .map(([pid, val]) => `<span class="badge badge-brand">#${escapeHtml(pid)}: ${escapeHtml(val)}</span>`)
      .join(" ");

    const modeBadges = Object.keys(byMode).length
      ? Object.entries(byMode)
          .map(([k, v]) => `<span class="badge badge-brand">${escapeHtml(k)}: ${escapeHtml(v)}</span>`)
          .join("")
      : `<span class="badge">No applied modes yet</span>`;

    const behind = mc.blocks_behind_tip;
    const isAtTip = Boolean(mc.synced) || (typeof behind === "number" && behind <= 0 && !mc.sync_note);
    const syncBadge = mc.available
      ? isAtTip
        ? `<span class="badge badge-ok">At Signet tip</span>`
        : typeof behind === "number"
          ? `<span class="badge badge-warn">${fmtNum(behind)} behind tip</span>`
          : `<span class="badge badge-warn">${escapeHtml(mc.sync_note || "Sync status pending")}</span>`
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
          <div class="stat-label">Shielded Supply</div>
          <div class="stat-value mono">${escapeHtml(supplyMsc)} <span class="stat-unit">MSC (#1)</span></div>
          <div class="stat-sub">${extraSupplyBadges || '<span class="badge">Property #1 Turnstile</span>'}</div>
        </div>
      `;
    }

    const f = d.featured || {};
    const shielded = f.shielded || [];
    const qsb = f.qsb || [];
    const musd = f.musd || [];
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

    const musdRows = musd
      .map(
        (x, idx) => `
          <a class="tx-row" href="#/tx/${escapeHtml(x.txid)}" data-target="${escapeHtml(x.txid)}">
            <div class="tx-row-left">
              <span class="step-num">$${idx + 1}</span>
              <div>
                <div class="tx-row-title">${escapeHtml(x.label)}</div>
                <div class="tx-row-hash">${escapeHtml(shortHash(x.txid, 16, 12))}</div>
              </div>
            </div>
            <div class="tx-row-right">
              <span class="badge badge-ok">${x.block != null ? `Block ${fmtNum(x.block)}` : "Signet"}</span>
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

    const musdDocs = [
      { label: "Pegged Bond Spec", file: "PEG-DESIGN.md" },
      { label: "BitVM2 Vault", file: "BITVM-BRIDGE.md" },
      { label: "Signet mUSD Demo", file: "SIGNET-MUSD-DEMO.md" },
      { label: "Issuer Quick-Start", file: "ISSUER-QUICKSTART.md" },
    ];

    const musdCard = musdRows
      ? `
        <div class="sheet">
          <div class="sheet-head">
            <h3 class="sheet-title">mUSD Stablecoin &amp; Proof-of-Reserve (MCPR1)</h3>
            <span class="badge badge-ok">Public Signet</span>
          </div>
          <div class="sheet-body">
            <div class="timeline">${musdRows}</div>
          </div>
          ${renderDocFoot(musdDocs)}
        </div>`
      : "";

    const featuredEl = document.getElementById("featured-grid");
    if (featuredEl) {
      featuredEl.innerHTML = `
        <div class="sheet">
          <div class="sheet-head">
            <h3 class="sheet-title">#767 Plonky3 STARK Shielded MSC Lifecycle</h3>
            <span class="badge badge-brand">Public Signet</span>
          </div>
          <div class="sheet-body">
            <div class="timeline">${shieldedRows || '<p class="section-sub">No featured shielded transactions returned.</p>'}</div>
          </div>
          ${renderDocFoot(shieldedDocs)}
        </div>
        <div class="sheet">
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
        ${musdCard}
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
      if (musd[0]) chips.push({ label: musd[0].label, hash: `#/tx/${musd[0].txid}` });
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
    const verdict = String(carrier.consensus_verdict || (carrier.canonical ? "CANONICAL (UNVERIFIED)" : "NON-CANONICAL"));
    // Check negative words ('invalid'/'refused') BEFORE positive 'valid'/'applied' so 'invalid' never matches 'valid'!
    const verdictClass = /\b(?:invalid|refused|non-canonical)\b/i.test(verdict)
      ? "badge-err"
      : /\bapplied\b|^valid:/i.test(verdict)
        ? "badge-ok"
        : "badge-warn";
    const unitLabel = Number(carrier.property) === 1 ? "MSC" : `units (Property #${carrier.property})`;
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
          ${summaryText ? `<p class="summary-note">${escapeHtml(summaryText)}</p>` : ""}
          ${renderKvGrid([
            ["Mode", escapeHtml(carrier.mode_name || carrier.mode)],
            ["Property ID", `#${escapeHtml(carrier.property)}`],
            ["Turnstile Delta", `${escapeHtml(carrier.delta || "0")} ${escapeHtml(unitLabel)}`],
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

  function renderRiskDisclosureBanner(disclosure, evmReserve, actualSupply) {
    const disc = disclosure || {
      backing_model: "undisclosed_offchain",
      trust_tier_badge: "Undisclosed Off-Chain Custody (Verify Report)",
      upstream_freeze_risk: true,
      custody_model: "Undisclosed Reserve Model (bare 72-byte MCPR1 digest)",
      freeze_risk_summary:
        "No reserve_report.json disclosure is attached to this anchor. Holders must inspect the published reserve report and dual BIP-340 attestation to determine whether funds rely on a bank, Circle/Tether EVM vault, or bankless mBTC bond.",
      shielding_note:
        "Shielding into smsc1/msc1 hides Mastercoin senders, recipients, and internal amounts inside Plonky3 STARKs, but cannot remove upstream issuer/custodian freeze power over the backing reserve.",
    };
    const isZeroFreeze = disc.upstream_freeze_risk === false;
    const badgeCls = isZeroFreeze ? "badge-ok" : "badge-warn";
    const evm = evmReserve || disc.evm_reserve || null;

    let evmHtml = "";
    if (evm) {
      const lc = evm.live_check || {};
      const expUrl = safeHttpsUrl(evm.vault_explorer_url);
      let liveBalCell = '<span class="badge badge-warn">RPC Unconfigured</span>';
      if (lc.ok === true && lc.formatted != null) {
        if (evm.evm_covers_l1_supply === false) {
          liveBalCell = `<span class="badge badge-err">${escapeHtml(lc.formatted)} ${escapeHtml(String(evm.asset || "").toUpperCase())} (Undercollateralized)</span>`;
        } else if (evm.evm_covers_l1_supply === true) {
          liveBalCell = `<span class="badge badge-ok">${escapeHtml(lc.formatted)} ${escapeHtml(String(evm.asset || "").toUpperCase())} (${fmtNum(evm.evm_coverage_bps)} bps)</span>`;
        } else {
          liveBalCell = `<span class="badge badge-brand">${escapeHtml(lc.formatted)} ${escapeHtml(String(evm.asset || "").toUpperCase())}</span>`;
        }
      } else if (lc.rpc_error) {
        liveBalCell = `<span class="badge badge-warn" title="${escapeHtml(lc.rpc_error)}">${escapeHtml(lc.status || "unavailable")}</span>`;
      }
      evmHtml = `
        <div class="mt-sm">
          ${renderKvGrid([
            ["EVM Chain", `${escapeHtml(evm.chain_name || evm.chain_id)} (#${escapeHtml(evm.chain_id)})`],
            ["Token Contract", evm.canonical_token_pinned ? `<span class="badge badge-ok">Canonical Pinned</span> ${escapeHtml(shortHash(evm.token_contract, 8, 6))}` : `<span class="badge badge-warn">Custom ERC-20</span> ${escapeHtml(shortHash(evm.token_contract, 8, 6))}`],
            ["Vault Address", expUrl ? `<a class="mono-link" target="_blank" rel="noopener noreferrer" href="${escapeHtml(expUrl)}">${escapeHtml(shortHash(evm.vault_address, 10, 8))} &nearr;</a>` : escapeHtml(shortHash(evm.vault_address, 10, 8))],
            ["Live EVM Balance", liveBalCell],
            actualSupply != null ? ["Live Mastercoin L1 Supply", escapeHtml(actualSupply)] : ["Live Mastercoin L1 Supply", ""],
            lc.block_number != null ? ["EVM Block", fmtNum(lc.block_number)] : ["EVM Block", ""],
          ])}
        </div>`;
    }

    return `
      <div class="status-card${isZeroFreeze ? "" : " warning"} disclosure-card">
        <div class="disclosure-head">
          <strong>Trust &amp; Freeze-Risk Disclosure</strong>
          <span class="badge ${badgeCls}">${escapeHtml(disc.trust_tier_badge || disc.backing_model || "Disclosed")}</span>
        </div>
        <div class="disclosure-body">
          <div><strong>Custody &amp; Freeze Risk:</strong> ${escapeHtml(disc.freeze_risk_summary || "")}</div>
          <div class="disclosure-sub"><strong>Shielding Boundary (<code>smsc1</code>/<code>msc1</code>):</strong> ${escapeHtml(disc.shielding_note || "")}</div>
        </div>
        ${evmHtml}
      </div>`;
  }

  function renderMcpr1Card(por, txMeta = {}) {
    const isRejected =
      txMeta.invalid === true ||
      por.issuer_authorized === false ||
      por.supply_covered === false ||
      por.evm_supply_covered === false ||
      por.expired === true;
    let badgeClass = "badge-warn";
    let badgeText = "L1 Digest Commitment (Off-Chain Audit Sig Required)";
    if (isRejected) {
      badgeClass = "badge-err";
      badgeText = por.issuer_authorized === false
        ? "Spoofed MCPR1 (Sender != Property Issuer)"
        : por.evm_supply_covered === false
          ? "Undercollateralized EVM Reserve Vault"
          : por.supply_covered === false
            ? "Undercollateralized vs Actual L1 Supply"
            : por.expired === true
              ? "Expired MCPR1 Anchor"
              : "Consensus Invalid / Rejected";
    } else if (por.solvency_verified === true && por.auditor_quorum_verified === true) {
      badgeClass = "badge-ok";
      badgeText = "Auditor Dual-Sig + L1 Supply Verified";
    } else if (por.l1_anchor_verified === true) {
      badgeClass = "badge-brand";
      badgeText = "Issuer-Anchored L1 Claim (Issuer & L1 Supply Verified)";
    } else if (txMeta.unconfirmed) {
      badgeClass = "badge-warn";
      badgeText = "Unconfirmed MCPR1 Claim (0-conf)";
    }

    const warnings = Array.isArray(por.verification_warnings) ? por.verification_warnings : [];
    const warnHtml = warnings.length
      ? `<p class="summary-note">${warnings.map((w) => escapeHtml(w)).join(" · ")}</p>`
      : "";

    return `
      <div class="sheet">
        <div class="sheet-head">
          <h3 class="sheet-title">Proof-of-Reserve L1 Commitment (MCPR1 v${escapeHtml(por.version ?? 1)})</h3>
          <span class="badge ${badgeClass}">${escapeHtml(badgeText)}</span>
        </div>
        <div class="sheet-body">
          ${renderRiskDisclosureBanner(por.backing_disclosure, null, por.actual_l1_supply)}
          ${warnHtml}
          ${renderKvGrid([
            ["Property ID", `#${escapeHtml(por.property)}`],
            ["Attestation Epoch", fmtNum(por.epoch)],
            ["Claimed Off-Chain Reserves", escapeHtml(por.offchain_reserves)],
            ["Claimed L1 Supply", escapeHtml(por.l1_circulating)],
            por.actual_l1_supply != null ? ["Live Node L1 Supply", escapeHtml(por.actual_l1_supply)] : ["Live Node L1 Supply", ""],
            ["Claimed Coverage", `${fmtNum(por.reserve_ratio_bps)} bps`],
            por.issuer_authorized != null
              ? ["Issuer Authorization", por.issuer_authorized ? '<span class="badge badge-ok">Matches Property Issuer</span>' : '<span class="badge badge-err">Mismatch (Non-Issuer Sender)</span>']
              : ["Issuer Authorization", ""],
            ["Expiry", `${escapeHtml(fmtTime(por.expiry_unix))}${por.expired ? ' <span class="badge badge-err">Expired</span>' : ""}`],
          ])}
          ${
            por.attestation_digest
              ? `<div class="layer-list"><div class="digest-row"><span><span class="digest-tag">Committed PoR Digest</span> &nbsp; ${escapeHtml(por.attestation_digest)}</span>${copyBtn(por.attestation_digest, "Copy", true)}</div></div>`
              : ""
          }
        </div>
      </div>
    `;
  }

  function renderPegCard(dp, pegStatus, txMeta = {}) {
    const pg = dp.peg || {};
    const liveCov = pegStatus ? (pegStatus.coverage_bps ?? pegStatus.coveragebps) : null;
    const headerBadge = txMeta.invalid
      ? '<span class="badge badge-err">Rejected / Inactive on L1</span>'
      : pegStatus && pegStatus.regime
        ? `<span class="badge badge-ok">Live Peg (${escapeHtml(pegStatus.regime)})</span>`
        : '<span class="badge badge-warn">Decoded Payload (Feature 22 Inactive on Signet)</span>';
    const rows = [
      ["Operation", escapeHtml(dp.type || dp.peg_operation || "Pegged Currency")],
      pg.mode_label ? ["Peg Mode", escapeHtml(pg.mode_label)] : null,
      dp.name ? ["Token Name", escapeHtml(dp.name)] : null,
      dp.property != null ? ["Property ID", `#${escapeHtml(dp.property)}`] : null,
      pg.bond_property != null ? ["Bond Property", `#${escapeHtml(pg.bond_property)}`] : null,
      pg.coverage_buffer_bps ? ["Coverage Buffer", `${fmtNum(pg.coverage_buffer_bps)} bps`] : null,
      pg.ratio_num && pg.ratio_den ? ["Fixed Ratio", `${fmtNum(pg.ratio_num)} : ${fmtNum(pg.ratio_den)}`] : null,
      pg.epoch_blocks ? ["Settlement Epoch", `${fmtNum(pg.epoch_blocks)} blocks`] : null,
      pg.withdraw_delay_blocks ? ["Withdraw Timelock", `${fmtNum(pg.withdraw_delay_blocks)} blocks`] : null,
      pg.oracle_count ? ["Oracle Quorum", `${fmtNum(pg.oracle_threshold)}-of-${fmtNum(pg.oracle_count)}`] : null,
      dp.oracle_count && !pg.oracle_count ? ["New Oracle Quorum", `${fmtNum(dp.oracle_threshold)}-of-${fmtNum(dp.oracle_count)}`] : null,
      dp.amount ? ["Amount", escapeHtml(dp.amount)] : null,
      dp.action ? ["Action", escapeHtml(dp.action)] : null,
      dp.price_usd ? ["Attested BTC/USD Price", `$${escapeHtml(dp.price_usd)}`] : null,
      dp.backed_supply != null ? ["Vault Backed Supply", escapeHtml(dp.backed_supply)] : null,
      pegStatus && pegStatus.regime ? ["Live Node Regime", escapeHtml(pegStatus.regime)] : null,
      liveCov != null ? ["Live Coverage", `${fmtNum(liveCov)} bps`] : null,
    ].filter(Boolean);

    const pegDisclosure = {
      backing_model: "bankless_mbtc_bond",
      trust_tier_badge: "Bankless mBTC Bond — Zero Issuer Freeze",
      upstream_freeze_risk: false,
      freeze_risk_summary:
        "Zero issuer freeze or arbitrary minting on Mastercoin L1. Residual risks: BTC volatility (>16.7% drop below 120% buffer triggers pro-rata haircuts), >50% oracle quorum capture (bounded by rolling circuit breaker), and underlying mBTC bridge vault security.",
      shielding_note:
        "Shielding into smsc1/msc1 hides Mastercoin senders, recipients, and internal transfer amounts inside Plonky3 STARKs; transparent Shield/Unshield edges expose the property ID and boundary amounts.",
    };

    const oracles = pg.oracles || dp.oracles || [];
    return `
      <div class="sheet">
        <div class="sheet-head">
          <h3 class="sheet-title">Mastercoin Pegged Currency Engine (PEG-DESIGN.md)</h3>
          ${headerBadge}
        </div>
        <div class="sheet-body">
          ${renderRiskDisclosureBanner(pegDisclosure, null, null)}
          ${renderKvGrid(rows)}
          ${
            oracles.length
              ? `<div class="layer-list">${oracles
                  .map(
                    (addr, i) => `
                    <div class="digest-row">
                      <span><span class="digest-tag">Oracle #${i + 1}</span> &nbsp; ${addrLink(addr)}</span>
                      ${copyBtn(addr, "Copy", true)}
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
    if (currentTarget !== txid) return;
    if (!ok) {
      out.innerHTML = `<div class="status-card error"><strong>Transaction lookup failed:</strong> ${escapeHtml(d.error || "Not found on public Signet")}</div>`;
      return;
    }

    const mc = d.mastercoin || {};
    const dp = mc.decoded_payload || {};
    const confs = Number(d.confirmations || 0);
    const confBadge = confs > 0
      ? `<span class="badge badge-ok">${fmtNum(confs)} confirmation${confs === 1 ? "" : "s"}</span>`
      : `<span class="badge badge-warn">Unconfirmed (mempool)</span>`;

    const carrier =
      mc.shielded_mcpt_carrier ||
      ((d.input_script_analysis || []).find((x) => x.mcpt_carrier) || {}).mcpt_carrier ||
      null;

    const txCrossUrl = safeHttpsUrl(d.cross_check);
    let html = `
      <div class="sheet">
        <div class="sheet-head">
          <h2 class="sheet-title">Verified Signet Transaction</h2>
          <div class="flex-badges">
            ${confBadge}
            ${txCrossUrl ? `<a class="btn btn-secondary btn-sm" target="_blank" rel="noopener" href="${escapeHtml(txCrossUrl)}">Cross-check on mempool.space &nearr;</a>` : ""}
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

    const omni = mc.omni_gettransaction;
    const omniValid = omni && typeof omni.valid === "boolean"
      ? omni.valid
      : typeof mc.consensus_valid === "boolean"
        ? mc.consensus_valid
        : null;
    const txMeta = {
      invalid: omniValid === false,
      unconfirmed: confs <= 0,
    };

    if (carrier) {
      html += renderMcptCard(carrier, mc.summary);
    } else if (omni || (mc.omni_class_c_payloads || []).length || mc.summary) {
      const omniBadge =
        omniValid === true
          ? '<span class="badge badge-ok">Valid</span>'
          : omniValid === false
            ? '<span class="badge badge-err">Invalid</span>'
            : confs <= 0
              ? '<span class="badge badge-warn">Unconfirmed (0-conf)</span>'
              : '<span class="badge">Class C Decoded</span>';
      const propVal = omni && omni.propertyid != null
        ? `#${escapeHtml(omni.propertyid)}`
        : dp.property != null
          ? `#${escapeHtml(dp.property)}`
          : "";
      html += `
        <div class="sheet">
          <div class="sheet-head">
            <h3 class="sheet-title">Mastercoin / Omni Layer Decoding</h3>
            ${omniBadge}
          </div>
          <div class="sheet-body">
            ${mc.summary ? `<p class="summary-note">${escapeHtml(mc.summary)}</p>` : ""}
            ${
              omni
                ? renderKvGrid([
                    ["Type", escapeHtml(omni.type)],
                    ["Property", propVal],
                    ["Amount", omni.amount != null ? escapeHtml(omni.amount) : ""],
                    ["Confirmations", fmtNum(omni.confirmations)],
                    ["Sender", omni.sendingaddress ? addrLink(omni.sendingaddress, true) : "—"],
                    ["Recipient", omni.referenceaddress ? addrLink(omni.referenceaddress, true) : "—"],
                    omni.invalidreason ? ["Invalid Reason", escapeHtml(omni.invalidreason)] : ["Invalid Reason", ""],
                  ])
                : ""
            }
            ${(mc.omni_class_c_payloads || []).length ? `<pre class="code-block code-block-spaced">${escapeHtml(JSON.stringify(mc.omni_class_c_payloads, null, 2))}</pre>` : ""}
          </div>
        </div>
      `;
    }

    if (!carrier && dp.mcpr1) {
      html += renderMcpr1Card(dp.mcpr1, txMeta);
    }
    if (!carrier && (dp.peg || dp.peg_operation || mc.omni_getpegstatus || mc.omni_getpeginfo)) {
      html += renderPegCard(dp, mc.omni_getpeginfo || mc.omni_getpegstatus, txMeta);
    }

    if (d.pqsb) {
      html += `
        <div class="sheet">
          <div class="sheet-head">
            <h3 class="sheet-title">PQSB-SegWit Post-Quantum Hash Witness</h3>
            <span class="badge badge-ok">Hash-Based PQ Detected</span>
          </div>
          <div class="sheet-body">
            <pre class="code-block code-block-rounded">${escapeHtml(JSON.stringify(d.pqsb.detail || d.pqsb, null, 2))}</pre>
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
          <div class="kv-key table-heading">Inputs</div>
          <div class="table-wrap table-wrap-spaced">
            <table>
              <thead><tr><th>#</th><th>Prevout</th><th>Address</th><th>Type</th><th>Sats</th><th>Witness</th></tr></thead>
              <tbody>${inputRows}</tbody>
            </table>
          </div>
          <div class="kv-key table-heading">Outputs</div>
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
    if (currentTarget !== addr) return;
    if (!ok) {
      out.innerHTML = `<div class="status-card error"><strong>Address lookup failed:</strong> ${escapeHtml(d.error || "Not found on public Signet")}</div>`;
      return;
    }

    if (d.public_history === false) {
      out.innerHTML = `
        <div class="sheet">
          <div class="sheet-head">
            <h2 class="sheet-title">Mastercoin Private Receive Address (${escapeHtml(d.address_network || "Signet")})</h2>
            <span class="badge badge-brand">Zero On-Chain Footprint</span>
          </div>
          <div class="sheet-body">
            <div class="hash-bar">
              <span>${escapeHtml(d.address)}</span>
              ${copyBtn(d.address, "Copy Address")}
            </div>
            <p class="summary-note-tight">${escapeHtml(d.note || "Wallet-side private address.")}</p>
          </div>
        </div>
      `;
      out.scrollIntoView({ behavior: "smooth", block: "start" });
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

    const addrCrossUrl = safeHttpsUrl(d.cross_check);
    let html = `
      <div class="sheet">
        <div class="sheet-head">
          <h2 class="sheet-title">Verified Signet Address</h2>
          ${addrCrossUrl ? `<a class="btn btn-secondary btn-sm" target="_blank" rel="noopener" href="${escapeHtml(addrCrossUrl)}">Cross-check on mempool.space &nearr;</a>` : ""}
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
            <pre class="code-block code-block-rounded">${escapeHtml(JSON.stringify(d.mastercoin_balances, null, 2))}</pre>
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
          <div class="kv-key table-heading">Unspent Outputs (UTXOs)</div>
          <div class="table-wrap table-wrap-spaced">
            <table>
              <thead><tr><th>Outpoint</th><th>Value</th><th>Local Node Verification</th></tr></thead>
              <tbody>${utxoRows || '<tr><td colspan="3" class="section-sub">No unspent outputs</td></tr>'}</tbody>
            </table>
          </div>
          <div class="kv-key table-heading">Recent Transactions</div>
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

  /* Exact BigInt Phase B mUSD Peg Simulator (mirrors mastercoin-issuer::peg_math) */
  function initPegSimulator() {
    const outEl = document.getElementById("peg-sim-results");
    const badgeEl = document.getElementById("peg-regime-badge");
    if (!outEl || !badgeEl) return;

    const SCALE = 100000000n;
    const MAX_I64 = 9223372036854775807n;
    const BUFFER_BPS = 12000n;
    const MIN_BPS = 10000n;
    const STALE_BLOCKS = 144n;
    const STALE_ESCALATION = 1440n;

    // Parse decimal strings directly into exact 1e8 BigInt willets without IEEE-754 float53 precision loss!
    const parseDecimalWillets = (rawVal, fallbackStr) => {
      const s = String(rawVal == null || String(rawVal).trim() === "" ? fallbackStr : rawVal).trim();
      const m = s.match(/^(\d+)(?:\.(\d+))?$/);
      if (!m) return { ok: false, value: 0n };
      const whole = BigInt(m[1]);
      const fracStr = (m[2] || "").slice(0, 8).padEnd(8, "0");
      const val = whole * SCALE + BigInt(fracStr);
      if (val > MAX_I64) return { ok: false, overflow: true, value: MAX_I64 };
      return { ok: true, value: val };
    };

    const readAtomic = (id, fallbackStr) => {
      const el = document.getElementById(id);
      return parseDecimalWillets(el ? el.value : fallbackStr, fallbackStr);
    };

    const fmtBigInt = (b) => b.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",");

    const fmtUnits = (willets, decimals = 4) => {
      const whole = willets / SCALE;
      const frac = String(willets % SCALE).padStart(8, "0").slice(0, decimals);
      return `${fmtBigInt(whole)}.${frac}`;
    };

    function recompute() {
      const bondR = readAtomic("peg-bond-btc", "2.0");
      const priceR = readAtomic("peg-price-usd", "96000");
      const supplyR = readAtomic("peg-supply-usd", "150000");
      const deltaR = readAtomic("peg-delta-usd", "5000");
      const redeemR = readAtomic("peg-redeem-usd", "24000");
      const totalMbtcR = readAtomic("peg-total-mbtc", "10.0");
      const backedMbtcR = readAtomic("peg-backed-mbtc", "10.2");

      const allParsed = [bondR, priceR, supplyR, deltaR, redeemR, totalMbtcR, backedMbtcR];
      if (allParsed.some((r) => !r.ok)) {
        const msg = allParsed.some((r) => r.overflow)
          ? "Input exceeds consensus INT64_MAX (92,233,720,368.54775807 units)."
          : "Inputs must be non-negative decimal numbers (up to 8 fractional digits).";
        outEl.innerHTML = `<div class="status-card error">${escapeHtml(msg)}</div>`;
        return;
      }

      const bond = bondR.value;
      const price = priceR.value;
      const supply = supplyR.value;
      const delta = deltaR.value;
      const redeem = redeemR.value;
      const totalMbtc = totalMbtcR.value;
      const backedMbtc = backedMbtcR.value;

      const rawStale = Number((document.getElementById("peg-stale-blocks") || {}).value);
      const staleAge = BigInt(
        Number.isFinite(rawStale) && rawStale > 0 ? Math.min(Math.floor(rawStale), 1000000000) : 0
      );

      if (price <= 0n) {
        outEl.innerHTML = `<div class="status-card error">Oracle BTC/USD price must be &gt; 0.</div>`;
        return;
      }

      const covBps = supply === 0n ? null : (price * bond * 10000n) / (SCALE * supply);
      let regime = "OPEN";
      if (staleAge > STALE_ESCALATION) {
        regime = "STALE_EXIT";
      } else if (covBps !== null && covBps < MIN_BPS) {
        regime = "RECOVERY";
      } else if (covBps !== null && covBps < BUFFER_BPS) {
        regime = "CUSHION";
      }

      const tripwireOk = totalMbtc <= MAX_I64 && totalMbtc <= backedMbtc;
      const heartbeatFresh = staleAge <= STALE_BLOCKS;
      const settlementDeferred = !heartbeatFresh && regime !== "STALE_EXIT";

      const postSupply = supply + delta;
      const gradFloorBps = delta > 0n && postSupply > 0n
        ? MIN_BPS + ((BUFFER_BPS - MIN_BPS) * delta) / postSupply
        : BUFFER_BPS;
      const postCovBps = postSupply > 0n ? (price * bond * 10000n) / (SCALE * postSupply) : null;
      const preNotRecovery = supply === 0n || (covBps !== null && covBps >= MIN_BPS);
      const issuanceAllowed =
        delta > 0n &&
        postSupply <= MAX_I64 &&
        preNotRecovery &&
        postCovBps !== null &&
        postCovBps >= gradFloorBps &&
        tripwireOk &&
        heartbeatFresh &&
        regime !== "STALE_EXIT";

      const cappedRedeem = redeem > supply ? supply : redeem;
      const rawPar = (cappedRedeem * SCALE) / price;
      const parSats = rawPar > MAX_I64 ? MAX_I64 : rawPar;
      const proRataShare = supply > 0n ? (bond * cappedRedeem) / supply : 0n;
      const payoutSats = supply > 0n ? (parSats < proRataShare ? parSats : proRataShare) : 0n;

      const badgeClass =
        regime === "OPEN" && tripwireOk && heartbeatFresh
          ? "badge-ok"
          : regime === "CUSHION" && tripwireOk && heartbeatFresh
            ? "badge-warn"
            : "badge-err";
      badgeEl.className = `badge ${badgeClass}`;
      badgeEl.textContent = `${regime} · ${covBps === null ? "No Supply" : `${fmtBigInt(covBps)} bps`}`;

      let blockReason = "Allowed (Post-Mint >= Graduated Floor)";
      if (delta <= 0n) blockReason = "Rejected: Mint Delta Must Be > 0";
      else if (postSupply > MAX_I64) blockReason = "Rejected: Post-Supply Exceeds INT64_MAX";
      else if (!tripwireOk) blockReason = "Frozen: Vault backed_supply Tripwire";
      else if (regime === "STALE_EXIT") blockReason = "Frozen: STALE_EXIT (> 1,440 Blocks)";
      else if (!heartbeatFresh) blockReason = "Frozen: Heartbeat Stale (> 144 Blocks)";
      else if (!preNotRecovery) blockReason = "Frozen: RECOVERY (< 10,000 bps)";
      else if (postCovBps === null || postCovBps < gradFloorBps) {
        blockReason = `Frozen: Post-Cov ${postCovBps === null ? 0n : postCovBps} < Floor ${gradFloorBps} bps`;
      }

      const covText = covBps === null
        ? "null (initial supply = 0)"
        : `${escapeHtml(fmtBigInt(covBps))} bps (${escapeHtml(fmtBigInt(covBps / 100n))}.${escapeHtml(String(covBps % 100n).padStart(2, "0"))}%)`;
      const postCovText = postCovBps === null ? "null (0 supply)" : `${fmtBigInt(postCovBps)} bps`;
      const payoutText = settlementDeferred
        ? `Deferred (Stale 145–1,440 blk) · Est. ${escapeHtml(fmtUnits(payoutSats, 6))} mBTC`
        : `${escapeHtml(fmtUnits(payoutSats, 6))} mBTC ($${escapeHtml(fmtUnits((payoutSats * price) / SCALE, 2))})`;

      outEl.innerHTML = renderKvGrid([
        ["Phase B Regime", `<span class="badge ${badgeClass}">${escapeHtml(regime)}</span>`],
        ["Collateral Value", `$${escapeHtml(fmtUnits((bond * price) / SCALE, 2))}`],
        ["Coverage Ratio", covText],
        ["Graduated Mint Floor", `${escapeHtml(fmtBigInt(gradFloorBps))} bps (Post-Mint: ${escapeHtml(postCovText)})`],
        ["Vault Solvency Tripwire", tripwireOk ? '<span class="badge badge-ok">PASS (backed >= supply)</span>' : '<span class="badge badge-err">TRIPPED (Type 58/60 Frozen)</span>'],
        ["Type 58 Mint Verdict", issuanceAllowed ? `<span class="badge badge-ok">${escapeHtml(blockReason)}</span>` : `<span class="badge badge-err">${escapeHtml(blockReason)}</span>`],
        ["Type 59 Par Claim", `${escapeHtml(fmtUnits(parSats, 6))} mBTC`],
        ["Type 59 Epoch Payout", payoutText],
      ]);
    }

    const presets = {
      open: { bond: "2.00", price: "96000", supply: "150000", delta: "5000", redeem: "24000", stale: "4", totalMbtc: "10.00", backedMbtc: "10.20" },
      cushion: { bond: "2.00", price: "84000", supply: "150000", delta: "5000", redeem: "24000", stale: "6", totalMbtc: "10.00", backedMbtc: "10.20" },
      recovery: { bond: "2.00", price: "60000", supply: "150000", delta: "1000", redeem: "30000", stale: "8", totalMbtc: "10.00", backedMbtc: "10.20" },
      tripwire: { bond: "2.00", price: "96000", supply: "150000", delta: "1000", redeem: "24000", stale: "4", totalMbtc: "10.00", backedMbtc: "0.00" },
      stale: { bond: "2.00", price: "96000", supply: "150000", delta: "1000", redeem: "24000", stale: "1500", totalMbtc: "10.00", backedMbtc: "10.20" },
    };

    const presetWrap = document.getElementById("peg-presets");
    if (presetWrap) {
      presetWrap.addEventListener("click", (ev) => {
        const btn = ev.target.closest("[data-peg-preset]");
        if (!btn) return;
        const p = presets[btn.getAttribute("data-peg-preset")];
        if (!p) return;
        document.getElementById("peg-bond-btc").value = p.bond;
        document.getElementById("peg-price-usd").value = p.price;
        document.getElementById("peg-supply-usd").value = p.supply;
        document.getElementById("peg-delta-usd").value = p.delta;
        document.getElementById("peg-redeem-usd").value = p.redeem;
        document.getElementById("peg-stale-blocks").value = p.stale;
        document.getElementById("peg-total-mbtc").value = p.totalMbtc;
        document.getElementById("peg-backed-mbtc").value = p.backedMbtc;
        recompute();
      });
    }

    [
      "peg-bond-btc",
      "peg-price-usd",
      "peg-supply-usd",
      "peg-delta-usd",
      "peg-redeem-usd",
      "peg-stale-blocks",
      "peg-total-mbtc",
      "peg-backed-mbtc",
    ].forEach((id) => {
      const el = document.getElementById(id);
      if (el) el.addEventListener("input", recompute);
    });

    recompute();
  }

  const LAUNCH_CHAINS = {
    1: { name: "Ethereum Mainnet", short: "Eth", explorer: "https://etherscan.io" },
    10: { name: "Optimism", short: "OP", explorer: "https://optimistic.etherscan.io" },
    42161: { name: "Arbitrum One", short: "Arb", explorer: "https://arbiscan.io" },
    8453: { name: "Base", short: "Base", explorer: "https://basescan.org" },
  };

  const CANONICAL_LAUNCH_TOKENS = {
    "1:usdc": { contract: "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48", decimals: 6 },
    "1:usdt": { contract: "0xdac17f958d2ee523a2206206994597c13d831ec7", decimals: 6 },
    "1:eurc": { contract: "0x1abaea1f7c830bd89acc67ec4af516284b1bc33c", decimals: 6 },
    "1:paxg": { contract: "0x45804880de22913dafe09f4980848ece6ecbaf78", decimals: 18 },
    "1:xaut": { contract: "0x68749665ff8d2d112fa859aa293f07a622782f38", decimals: 6 },
    "10:usdc": { contract: "0x0b2c639c533813f4aa9d7837caf62653d097ff85", decimals: 6 },
    "10:usdt": { contract: "0x94b008aa00579c1307b0ef2c499ad98a8ce58e58", decimals: 6 },
    "42161:usdc": { contract: "0xaf88d065e77c8cc2239327c5edb3a432268e5831", decimals: 6 },
    "42161:usdt": { contract: "0xfd086bc7cd5c481dcc9c85ebe478a1c0b69fcbb9", decimals: 6 },
    "8453:usdc": { contract: "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913", decimals: 6 },
    "8453:usdt": { contract: "0xfde4c96c8593536e31f229ea8f37b2ada2699bb2", decimals: 6 },
    "8453:eurc": { contract: "0x60a3e35cc302bfa44cb288bc5a4f316fdb1adb42", decimals: 6 },
  };

  const FORBIDDEN_TRADEMARK_LABELS = new Set([
    "usdc",
    "usdt",
    "usd coin",
    "tether",
    "usdcx",
    "eurc",
    "euro coin",
    "paxg",
    "pax gold",
    "paxos gold",
    "xaut",
    "tether gold",
  ]);

  const LAUNCH_MODEL_META = {
    evm_usdc_backed: {
      asset: "usdc",
      unit: "mUSD",
      badge: "Proxy Dollar — Circle EVM Freeze Risk",
      freeze: "Circle holds a global EVM blacklist/freeze switch over USDC; freezing the reserve vault freezes backing even inside an immutable contract. Holders also assume wrapper/bridge custody or smart-contract risk.",
      shield: "Shielding into smsc1/msc1 hides Mastercoin senders, recipients, and transfer amounts inside Plonky3 STARKs (and blocks L1 Type 185 freezes on internal transfers), but does NOT remove Circle's upstream freeze power over the EVM vault or hide Shield/Unshield edge amounts.",
    },
    evm_usdt_backed: {
      asset: "usdt",
      unit: "mUSD",
      badge: "Proxy Dollar — Tether EVM Freeze Risk",
      freeze: "Tether holds a global EVM blacklist/freeze switch over USDT; freezing the reserve vault freezes backing even inside an immutable contract. Holders also assume wrapper/bridge custody or smart-contract risk.",
      shield: "Shielding into smsc1/msc1 hides Mastercoin senders, recipients, and transfer amounts inside Plonky3 STARKs (and blocks L1 Type 185 freezes on internal transfers), but does NOT remove Tether's upstream freeze power over the EVM vault or hide Shield/Unshield edge amounts.",
    },
    evm_eurc_backed: {
      asset: "eurc",
      unit: "mEUR",
      badge: "Proxy Euro — Circle EURC Freeze Risk",
      freeze: "Circle holds a global EVM blacklist/freeze switch over EURC; freezing the reserve vault freezes Euro backing even inside an immutable contract. Holders also assume wrapper/bridge custody or smart-contract risk.",
      shield: "Shielding into smsc1/msc1 hides Mastercoin senders, recipients, and transfer amounts inside Plonky3 STARKs (and blocks L1 Type 185 freezes on internal transfers), but does NOT remove Circle's upstream freeze power over the EVM EURC vault or hide Shield/Unshield edge amounts.",
    },
    evm_paxg_backed: {
      asset: "paxg",
      unit: "mXAU",
      badge: "Proxy Gold — Paxos PAXG Freeze & Vault Risk",
      freeze: "Paxos holds a global EVM freeze/wipe switch over PAXG and custodies the underlying London Good Delivery gold bars; freezing the reserve vault freezes backing even inside an immutable contract. Holders also assume wrapper/bridge custody or smart-contract risk.",
      shield: "Shielding into smsc1/msc1 hides Mastercoin senders, recipients, and transfer amounts inside Plonky3 STARKs (and blocks L1 Type 185 freezes on internal transfers), but does NOT remove Paxos's upstream freeze power over the EVM PAXG vault or hide Shield/Unshield edge amounts.",
    },
    evm_xaut_backed: {
      asset: "xaut",
      unit: "mXAU",
      badge: "Proxy Gold — Tether XAUt Freeze & Vault Risk",
      freeze: "Tether Gold holds a global EVM freeze/blacklist switch over XAUt and custodies the underlying Swiss gold bars; freezing the reserve vault freezes backing even inside an immutable contract. Holders also assume wrapper/bridge custody or smart-contract risk.",
      shield: "Shielding into smsc1/msc1 hides Mastercoin senders, recipients, and transfer amounts inside Plonky3 STARKs (and blocks L1 Type 185 freezes on internal transfers), but does NOT remove Tether's upstream freeze power over the EVM XAUt vault or hide Shield/Unshield edge amounts.",
    },
    bank_custody_usd: {
      asset: null,
      unit: "mUSD",
      badge: "Bank/T-Bill Custody — Off-Chain Freeze & Audit Risk",
      freeze: "Off-chain bank deposits and T-bills carry custodian insolvency, legal seizure, and issuer+auditor collusion risk. Bitcoin L1 cannot inspect bank vaults directly.",
      shield: "Shielding into smsc1/msc1 hides Mastercoin senders, recipients, and internal transfer amounts inside Plonky3 STARKs (blocking L1 Type 185 freezes on internal transfers), while transparent Shield/Unshield edges obey L1 freeze rules.",
    },
  };

  function shQuote(s) {
    return `'${String(s).replace(/'/g, "'\"'\"'")}'`;
  }

  function initPegLaunchGenerator() {
    const form = document.getElementById("peg-launch-form");
    const out = document.getElementById("peg-launch-out");
    if (!form || !out) return;

    const modelEl = document.getElementById("launch-model");
    const chainEl = document.getElementById("launch-chain");
    const vaultKindEl = document.getElementById("launch-vault-kind");
    const labelEl = document.getElementById("launch-label");

    function suggestLabel() {
      const m = LAUNCH_MODEL_META[modelEl?.value];
      const cid = Number(chainEl?.value || 42161);
      const cm = LAUNCH_CHAINS[cid] || { short: "EVM" };
      if (!m || !labelEl) return;
      if (m.asset === null) {
        labelEl.value = "mUSD (Bank PoR)";
      } else {
        const suffix = vaultKindEl?.value === "circle_xreserve" ? `${m.asset.toUpperCase()}x` : m.asset.toUpperCase();
        labelEl.value = `${m.unit} (${cm.short} ${suffix}-backed)`;
      }
    }

    if (modelEl && chainEl && vaultKindEl) {
      modelEl.addEventListener("change", () => {
        const m = LAUNCH_MODEL_META[modelEl.value];
        if (m && m.asset === "eurc" && chainEl.value !== "1" && chainEl.value !== "8453") {
          chainEl.value = "8453";
        } else if (m && (m.asset === "paxg" || m.asset === "xaut")) {
          chainEl.value = "1";
        }
        if (vaultKindEl.value === "circle_xreserve" && modelEl.value !== "evm_usdc_backed" && modelEl.value !== "evm_eurc_backed") {
          vaultKindEl.value = "multisig";
        }
        suggestLabel();
      });
      chainEl.addEventListener("change", suggestLabel);
      vaultKindEl.addEventListener("change", suggestLabel);
    }

    function renderLaunchKit(ev) {
      if (ev) ev.preventDefault();
      const net = String(document.getElementById("launch-network")?.value || "signet").trim();
      const model = String(modelEl?.value || "evm_usdc_backed").trim();
      const cid = Number(chainEl?.value || 42161);
      const vkind = String(vaultKindEl?.value || "multisig").trim();
      const vaultRaw = String(document.getElementById("launch-vault-addr")?.value || "").trim().toLowerCase();
      const propRaw = String(document.getElementById("launch-prop-id")?.value || "").trim();
      const label = String(labelEl?.value || "").trim();
      const l1Freeze = String(document.getElementById("launch-l1-freeze")?.value || "true") === "true";

      const meta = LAUNCH_MODEL_META[model];
      if (!meta) {
        out.innerHTML = `<div class="status-card error"><strong>Unsupported backing model.</strong></div>`;
        return;
      }
      if (!/^[1-9][0-9]*$/.test(propRaw)) {
        out.innerHTML = `<div class="status-card error"><strong>Invalid Property ID:</strong> enter a positive integer (&ge; 1).</div>`;
        return;
      }
      const propId = Number(propRaw);
      if (!label || label.length > 64 || !/^[\x20-\x7e]+$/.test(label) || /["\\]/.test(label)) {
        out.innerHTML = `<div class="status-card error"><strong>Invalid token label:</strong> use 1&ndash;64 printable ASCII characters without quotes or backslashes.</div>`;
        return;
      }
      if (meta.asset && FORBIDDEN_TRADEMARK_LABELS.has(label.toLowerCase())) {
        out.innerHTML = `<div class="status-card error"><strong>Anti-impersonation guard:</strong> bare trademark labels (USDC, USDT, EURC, PAXG, XAUt, USDCx) are refused. Use a transparent label like <code>${escapeHtml(meta.unit)} (${escapeHtml((LAUNCH_CHAINS[cid] || { short: "EVM" }).short)} ${escapeHtml(meta.asset.toUpperCase())}-backed)</code>.</div>`;
        return;
      }

      let evmReserve = null;
      let evmPreview = null;
      if (meta.asset) {
        if (!/^0x[0-9a-f]{40}$/.test(vaultRaw) || /^0x0{40}$/.test(vaultRaw)) {
          out.innerHTML = `<div class="status-card error"><strong>Invalid EVM vault address:</strong> enter a non-zero <code>0x</code> + 40 hex address.</div>`;
          return;
        }
        if (vkind === "circle_xreserve" && model !== "evm_usdc_backed" && model !== "evm_eurc_backed") {
          out.innerHTML = `<div class="status-card error"><strong>Invalid vault kind:</strong> <code>circle_xreserve</code> is only valid for Circle-issued assets (<code>evm_usdc_backed</code> or <code>evm_eurc_backed</code>).</div>`;
          return;
        }
        const tok = CANONICAL_LAUNCH_TOKENS[`${cid}:${meta.asset}`];
        if (!tok) {
          out.innerHTML = `<div class="status-card error"><strong>Unsupported canonical pair:</strong> no pinned canonical ${escapeHtml(meta.asset.toUpperCase())} contract on chain #${escapeHtml(cid)}. Switch to a canonical chain (e.g. Ethereum/Base for EURC; Ethereum for PAXG/XAUt).</div>`;
          return;
        }
        const cm = LAUNCH_CHAINS[cid];
        evmReserve = {
          chain_id: cid,
          asset: meta.asset,
          token_contract: tok.contract,
          canonical_token_pinned: true,
          token_decimals: tok.decimals,
          vault_address: vaultRaw,
          vault_kind: vkind,
          snapshot_block: null,
          snapshot_balance_raw: null,
        };
        evmPreview = {
          chain_id: cid,
          chain_name: cm.name,
          asset: meta.asset,
          token_contract: tok.contract,
          canonical_token_pinned: true,
          vault_address: vaultRaw,
          vault_explorer_url: `${cm.explorer}/token/${tok.contract}?a=${vaultRaw}`,
          live_check: { status: "preview" },
        };
      }

      const reportObj = {
        schema: "mcpr1_reserve_report_v1",
        network_tag: net,
        property_id: propId,
        token_label: label,
        backing_model: model,
        l1_freeze_enabled: l1Freeze,
        evm_reserve: evmReserve,
      };
      const canonJson = JSON.stringify(reportObj);
      const discPreview = {
        backing_model: model,
        trust_tier_badge: meta.badge,
        upstream_freeze_risk: true,
        freeze_risk_summary: meta.freeze,
        shielding_note: meta.shield,
        evm_reserve: evmPreview,
      };

      const changePlaceholder = net === "mainnet" ? "<your_bc1q_address>" : "<your_tb1q_address>";
      const shieldPrefix = net === "mainnet" ? "msc1..." : "smsc1...";
      const evmFlags = meta.asset
        ? ` \\\n  --evm-chain-id ${cid} --evm-vault ${vaultRaw} --evm-vault-kind ${vkind}`
        : "";
      const utxoKind = net === "mainnet" ? "p2pkh" : "p2wpkh";
      const cliRecipe = [
        `# 1. Emit canonical reserve_report.json (hashed into MCPR1 report_sha256)`,
        `./rust/target/release/mastercoin-issuer reserve-report \\`,
        `  --backing-model ${model} --network-tag ${net} --property ${propId} \\`,
        `  --token-label ${shQuote(label)} --l1-freeze-enabled ${l1Freeze}${evmFlags} \\`,
        `  --out reserve_report.json`,
        ``,
        `# 2. Dual-sign MC_ISSUER_POR_V1 attestation (issuer + independent auditor)`,
        `./rust/target/release/mastercoin-issuer por-sign \\`,
        `  --network-tag ${net} --property ${propId} --epoch 1 \\`,
        `  --l1-circulating 10000000000000 --offchain-reserves 10500000000000 \\`,
        `  --issuer-wif-file issuer.wif --auditor-wif-file auditor.wif \\`,
        `  --report-file reserve_report.json \\`,
        `  --timestamp "$(date +%s)" --expiry "$(($(date +%s) + 2592000))" > por_epoch1.json`,
        ``,
        `# 3. Verify offline & anchor the 72-byte MCPR1 commitment on Bitcoin L1`,
        `./rust/target/release/mastercoin-issuer por-verify \\`,
        `  --issuer-pubkey "<issuer_xonly_64hex>" --auditor-pubkey "<auditor_xonly_64hex>" \\`,
        `  --network-tag ${net} --attestation-file por_epoch1.json --report-file reserve_report.json`,
        `./rust/target/release/mastercoin-issuer anchor-por \\`,
        `  --issuer-pubkey "<issuer_xonly_64hex>" --auditor-pubkey "<auditor_xonly_64hex>" \\`,
        `  --network-tag ${net} --attestation-file por_epoch1.json --report-file reserve_report.json \\`,
        `  --utxo "<txid>:<vout>:<sats>:${utxoKind}:@issuer.wif" --change "${changePlaceholder}" --rate 2`,
        ``,
        `# 4. List for real native L1 BTC on built-in DEx (FREEDEX active on Mainnet & Signet)`,
        `#    Seller posts 100.00000000 of property #${propId} for 0.00105000 BTC (105,000 sats):`,
        `./rust/target/release/mastercoin-tx build-dex-sell \\`,
        `  --property ${propId} --action new --amount 10000000000 --btc-desired 105000 \\`,
        `  --time-limit 10 --min-fee 1000 \\`,
        `  --utxo "<seller_txid>:<vout>:<sats>:${utxoKind}:@issuer.wif" --change "${changePlaceholder}" --rate 2`,
        `#    Buyer accepts (Type 22, fee >= min-fee) then settles BTC (Class A Exodus-marked):`,
        `./rust/target/release/mastercoin-tx build-dex-accept \\`,
        `  --property ${propId} --amount 10000000000 --seller "<seller_address>" --min-fee-sats 1000 \\`,
        `  --utxo "<buyer_txid>:<vout>:<sats>:${utxoKind}:@buyer.wif" --change "<buyer_address>" --rate 2`,
        `./rust/target/release/mastercoin-tx build-dex-pay \\`,
        `  --seller "<seller_address>" --amount-sats 105000 \\`,
        `  --utxo "<buyer_txid>:<vout>:<sats>:${utxoKind}:@buyer.wif" --change "<buyer_address>" --rate 2`,
        ``,
        `# 5. Private peer-to-peer transfers (${shieldPrefix} Plonky3 STARK shielded pool; live on Signet today)`,
        `#    Shield property #${propId} -> send privately to recipient ${shieldPrefix} -> Unshield anytime`,
        `#    (See doc/mastercoin/PEGGED-CURRENCIES-GUIDE.md for mastercoin-private-sender & mastercoin-swap makers)`,
      ].join("\n");

      out.innerHTML = `
        ${renderRiskDisclosureBanner(discPreview, evmPreview, null)}
        <div class="kv-key table-heading mt-sm">Canonical <code>reserve_report.json</code> (100% deterministic)</div>
        <div class="hash-bar"><span>${escapeHtml(canonJson)}</span>${copyBtn(canonJson, "Copy JSON")}</div>
        <div class="kv-key table-heading mt-md">5-Step Launch, Anchor, BTC DEx &amp; Private-Send CLI Recipe ${copyBtn(cliRecipe, "Copy CLI Script")}</div>
        <pre class="code-block code-block-rounded">${escapeHtml(cliRecipe)}</pre>
      `;
    }

    form.addEventListener("submit", renderLaunchKit);
    renderLaunchKit();
  }

  function initProxyPorVerifier() {
    initPegLaunchGenerator();

    const evmForm = document.getElementById("evm-check-form");
    const evmOut = document.getElementById("evm-check-out");
    if (evmForm && evmOut) {
      evmForm.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        const chainId = String(document.getElementById("evm-chain-id")?.value || "").trim();
        const asset = String(document.getElementById("evm-asset")?.value || "").trim().toLowerCase();
        const vault = String(document.getElementById("evm-vault-addr")?.value || "").trim();
        const propRaw = String(document.getElementById("evm-prop-id")?.value || "").trim();
        if (!CANONICAL_LAUNCH_TOKENS[`${chainId}:${asset}`]) {
          evmOut.innerHTML = `<div class="status-card error"><strong>Unsupported canonical pair:</strong> no pinned canonical ${escapeHtml(asset.toUpperCase())} contract on chain #${escapeHtml(chainId)} (EURC is pinned on Ethereum/Base; PAXG and XAUt are pinned on Ethereum).</div>`;
          return;
        }
        if (!/^0x[0-9a-fA-F]{40}$/.test(vault) || /^0x0{40}$/i.test(vault)) {
          evmOut.innerHTML = `<div class="status-card error"><strong>Invalid vault address:</strong> enter a non-zero 0x + 40 hex EVM address.</div>`;
          return;
        }
        let path = `/evm-reserve/${encodeURIComponent(chainId)}/${encodeURIComponent(asset)}/${encodeURIComponent(vault)}`;
        if (propRaw) {
          if (!/^[1-9][0-9]*$/.test(propRaw)) {
            evmOut.innerHTML = `<div class="status-card error"><strong>Invalid property ID:</strong> must be a positive integer.</div>`;
            return;
          }
          path += `?property=${encodeURIComponent(propRaw)}`;
        }
        evmOut.innerHTML = `<div class="status-card"><span class="spinner"></span><span>Checking canonical EVM ${escapeHtml(asset.toUpperCase())} vault reserve&hellip;</span></div>`;
        const { ok, data: d } = await apiGet(path);
        if (!ok) {
          evmOut.innerHTML = `<div class="status-card error"><strong>Check failed:</strong> ${escapeHtml(d.error || "API error")}</div>`;
          return;
        }
        evmOut.innerHTML = renderRiskDisclosureBanner(d.backing_disclosure, d.evm_reserve, d.actual_l1_supply);
      });
    }

    const porForm = document.getElementById("por-inspect-form");
    const porOut = document.getElementById("por-inspect-out");
    if (porForm && porOut) {
      porForm.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        const repJson = String(document.getElementById("por-rep-input")?.value || "").trim();
        const attText = String(document.getElementById("por-att-input")?.value || "").trim();
        const txid = String(document.getElementById("por-txid-input")?.value || "").trim();
        if (!repJson) {
          porOut.innerHTML = `<div class="status-card error"><strong>Missing report:</strong> paste canonical <code>reserve_report.json</code>.</div>`;
          return;
        }
        const payload = { reserve_report_json: repJson };
        if (attText) payload.attestation = attText;
        if (txid) payload.txid = txid;

        porOut.innerHTML = `<div class="status-card"><span class="spinner"></span><span>Inspecting disclosure report &amp; cryptographic bindings&hellip;</span></div>`;
        let resp;
        let d;
        try {
          resp = await fetch(`${API}/por/inspect`, {
            method: "POST",
            headers: { "Content-Type": "application/json", Accept: "application/json" },
            body: JSON.stringify(payload),
          });
          d = await resp.json();
        } catch {
          porOut.innerHTML = `<div class="status-card error"><strong>Network error:</strong> could not reach ${escapeHtml(API)}/por/inspect.</div>`;
          return;
        }
        if (!resp.ok) {
          porOut.innerHTML = `<div class="status-card error"><strong>Validation failed:</strong> ${escapeHtml(d.error || `HTTP ${resp.status}`)}</div>`;
          return;
        }
        const sigCell = d.dual_sig_verified === true
          ? '<span class="badge badge-ok">Dual BIP-340 Verified</span>'
          : d.dual_sig_verified === false
            ? '<span class="badge badge-err">Invalid / Mismatch</span>'
            : '<span class="badge badge-warn">Run Offline CLI (No Server Key Check)</span>';
        const shaCell = d.report_sha_matches === true
          ? '<span class="badge badge-ok">Matches Attestation</span>'
          : d.report_sha_matches === false
            ? '<span class="badge badge-err">Mismatch (Tampered!)</span>'
            : '<span class="badge">Not Provided</span>';
        const txCell = d.tx_digest_matches === true
          ? '<span class="badge badge-ok">Matches On-Chain MCPR1</span>'
          : d.tx_digest_matches === false
            ? '<span class="badge badge-err">Mismatch / Missing Anchor</span>'
            : '<span class="badge">Not Provided</span>';
        const warnings = Array.isArray(d.warnings) ? d.warnings : [];
        porOut.innerHTML = `
          ${renderRiskDisclosureBanner(d.backing_disclosure, null, d.actual_l1_supply)}
          ${renderKvGrid([
            ["Report SHA-256", escapeHtml(shortHash(d.report_sha256, 12, 10))],
            ["Attestation Binding", shaCell],
            ["Dual BIP-340 Signatures", sigCell],
            ["On-Chain Anchor Match", txCell],
          ])}
          ${warnings.length ? `<p class="proxy-warn-note">${warnings.map((w) => escapeHtml(w)).join(" · ")}</p>` : ""}
          ${d.verify_cli_command ? `<div class="hash-bar mt-sm"><span>${escapeHtml(d.verify_cli_command)}</span>${copyBtn(d.verify_cli_command, "Copy CLI")}</div>` : ""}
        `;
      });
    }
  }

  function decimalStrToAtomic(raw, divisible = true) {
    const s = String(raw == null ? "" : raw).trim();
    const m = s.match(/^(\d+)(?:\.(\d+))?$/);
    if (!m) return "0";
    if (!divisible) return m[1];
    const whole = BigInt(m[1]);
    const frac = (m[2] || "").slice(0, 8).padEnd(8, "0");
    return (whole * 100000000n + BigInt(frac)).toString();
  }

  function renderDexSellsTable(sells) {
    if (!Array.isArray(sells) || sells.length === 0) {
      const sampleSell = [
        `./rust/target/release/mastercoin-tx build-dex-sell \\`,
        `  --property <id> --action new --amount 10000000000 --btc-desired 105000 \\`,
        `  --time-limit 10 --min-fee 1000 \\`,
        `  --utxo "<txid>:<vout>:<sats>:p2wpkh:@seller.wif" --change "<tb1q_seller>" --rate 2`,
      ].join("\n");
      return `
        <div class="status-card">
          <span>No active native L1 DEx BTC sell offers right now. Seed the first stablecoin &rarr; BTC offer with:</span>
        </div>
        <pre class="code-block code-block-rounded mt-sm">${escapeHtml(sampleSell)}</pre>
      `;
    }
    const rows = sells.map((s) => {
      const pid = Number(s.propertyid || 0);
      const pname = s.property_name || `Property #${pid}`;
      const div = s.divisible !== false;
      const seller = String(s.seller || "");
      const amtWillets = decimalStrToAtomic(s.amountavailable, div);
      const btcSats = decimalStrToAtomic(s.bitcoindesired, true);
      const minFeeSats = decimalStrToAtomic(s.minimumfee, true);
      const disc = s.backing_disclosure;
      const badgeHtml = disc
        ? `<span class="badge ${disc.upstream_freeze_risk ? "badge-warn" : "badge-ok"}">${escapeHtml(disc.trust_tier_badge || disc.backing_model || "Disclosed")}</span>`
        : `<span class="badge">Undisclosed</span>`;
      const buyerCli = [
        `# 1. Accept offer (Type 22; fee >= ${minFeeSats} sats)`,
        `./rust/target/release/mastercoin-tx build-dex-accept \\`,
        `  --property ${pid} --amount ${amtWillets} --seller ${shQuote(seller)} --min-fee-sats ${minFeeSats} \\`,
        `  --utxo "<buyer_txid>:<vout>:<sats>:p2wpkh:@buyer.wif" --change "<tb1q_buyer>" --rate 2`,
        `# 2. Pay BTC (Class A Exodus-marked settlement; zero OP_RETURN; pinned to seller & exact sats)`,
        `./rust/target/release/mastercoin-tx build-dex-pay \\`,
        `  --seller ${shQuote(seller)} --amount-sats ${btcSats} \\`,
        `  --expected-seller ${shQuote(seller)} --expected-amount-sats ${btcSats} \\`,
        `  --utxo "<buyer_txid>:<vout>:<sats>:p2wpkh:@buyer.wif" --change "<tb1q_buyer>" --rate 2`,
      ].join("\n");
      const actionRow = (amtWillets !== "0" && btcSats !== "0")
        ? `
        <tr>
          <td colspan="7">
            <details class="json-box">
              <summary>Buy #${escapeHtml(pid)} for BTC &mdash; Copy <code>build-dex-accept</code> + <code>build-dex-pay</code> CLI</summary>
              <div class="mt-sm">${copyBtn(buyerCli, "Copy Buyer CLI")}</div>
              <pre class="code-block code-block-rounded mt-sm">${escapeHtml(buyerCli)}</pre>
            </details>
          </td>
        </tr>`
        : `
        <tr>
          <td colspan="7"><span class="summary-note">All units currently reserved in pending accepts.</span></td>
        </tr>`;
      return `
        <tr>
          <td class="mono">#${escapeHtml(pid)} &middot; ${escapeHtml(pname)}</td>
          <td>${badgeHtml}</td>
          <td class="mono">${escapeHtml(String(s.amountavailable || "0"))}</td>
          <td class="mono">${escapeHtml(String(s.bitcoindesired || "0"))} BTC</td>
          <td class="mono">${escapeHtml(String(s.unitprice || "0"))}</td>
          <td class="mono">${escapeHtml(String(s.timelimit || 0))} blk / ${escapeHtml(minFeeSats)} sat</td>
          <td><a class="mono-link" href="#/address/${encodeURIComponent(seller)}">${escapeHtml(shortHash(seller, 8, 6))}</a></td>
        </tr>${actionRow}
      `;
    }).join("");
    return `
      <div class="kv-key table-heading mt-sm">Active Native L1 DEx Offers (Token &rarr; Native BTC)</div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Property</th>
              <th>Backing / Freeze</th>
              <th>Available</th>
              <th>BTC Desired</th>
              <th>Unit Price (BTC)</th>
              <th>Window / Min Fee</th>
              <th>Seller</th>
            </tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    `;
  }

  function renderMetaDexMarketsTable(markets) {
    if (!Array.isArray(markets) || markets.length === 0) {
      return `<p class="summary-note mt-md">No active MetaDEx (<code>Type 25</code>) token-to-token markets open yet. Pair any two properties with <code>mastercoin-tx build-swap</code>.</p>`;
    }
    const rows = markets.map((m) => `
      <tr>
        <td class="mono">#${escapeHtml(m.propertyidforsale)} &middot; ${escapeHtml(m.for_sale_name || "")}</td>
        <td class="mono">#${escapeHtml(m.propertyiddesired)} &middot; ${escapeHtml(m.desired_name || "")}</td>
        <td class="mono">${escapeHtml(m.offers)}</td>
      </tr>
    `).join("");
    return `
      <div class="kv-key table-heading mt-md">Active MetaDEx Markets (<code>Type 25</code> Order Books)</div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>For Sale</th>
              <th>Desired</th>
              <th>Open Orders</th>
            </tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    `;
  }

  function renderMetaDexOrdersTable(title, orders) {
    if (!Array.isArray(orders) || orders.length === 0) {
      return `<p class="summary-note mt-sm">${escapeHtml(title)}: none open.</p>`;
    }
    const rows = orders.map((o) => {
      const trader = String(o.address || "");
      return `
        <tr>
          <td class="mono">#${escapeHtml(o.propertyidforsale)} (${escapeHtml(String(o.amountremaining || "0"))})</td>
          <td class="mono">#${escapeHtml(o.propertyiddesired)} (${escapeHtml(String(o.amounttofill || "0"))})</td>
          <td><a class="mono-link" href="#/address/${encodeURIComponent(trader)}">${escapeHtml(shortHash(trader, 8, 6))}</a></td>
        </tr>
      `;
    }).join("");
    return `
      <div class="kv-key table-heading mt-md">${escapeHtml(title)}</div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Remaining For Sale</th>
              <th>Remaining To Fill</th>
              <th>Trader</th>
            </tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    `;
  }

  function initDexOrderbook() {
    const form = document.getElementById("dex-filter-form");
    const out = document.getElementById("dex-orderbook-out");
    if (!form || !out) return;

    async function loadOrderbook(ev) {
      if (ev) ev.preventDefault();
      const propA = String(document.getElementById("dex-prop-filter")?.value || "").trim();
      const propB = String(document.getElementById("dex-pair-filter")?.value || "").trim();

      if (propA && !/^[1-9][0-9]*$/.test(propA)) {
        out.innerHTML = `<div class="status-card error"><strong>Invalid Property ID:</strong> enter a positive integer.</div>`;
        return;
      }
      if (propB && !/^[1-9][0-9]*$/.test(propB)) {
        out.innerHTML = `<div class="status-card error"><strong>Invalid Counterparty ID:</strong> enter a positive integer.</div>`;
        return;
      }
      if (propB && !propA) {
        out.innerHTML = `<div class="status-card error"><strong>Missing base property:</strong> enter a Property ID when filtering a MetaDEx pair.</div>`;
        return;
      }
      if (propA && propB && propA === propB) {
        out.innerHTML = `<div class="status-card error"><strong>Invalid pair:</strong> Property ID and Counterparty ID must differ.</div>`;
        return;
      }

      const path = propA && propB
        ? `/orderbook/${encodeURIComponent(propA)}/${encodeURIComponent(propB)}`
        : propA
          ? `/orderbook/${encodeURIComponent(propA)}`
          : "/dex";
      out.innerHTML = `<div class="status-card"><span class="spinner"></span><span>Loading live Signet DEx &amp; MetaDEx orderbook&hellip;</span></div>`;
      const { ok, data: d } = await apiGet(path);
      if (!ok) {
        out.innerHTML = `<div class="status-card error"><strong>Orderbook unavailable:</strong> ${escapeHtml(d.error || "API error")}</div>`;
        return;
      }
      if (d.available === false) {
        out.innerHTML = `<div class="status-card error"><strong>Node DEx feed offline:</strong> ${escapeHtml(d.error || "Mastercoin RPC temporarily unavailable")}</div>`;
        return;
      }

      if (propA) {
        const pairHeading = propB
          ? `#${escapeHtml(d.property_a)} (${escapeHtml(d.property_a_name || "")}) ↔ #${escapeHtml(d.property_b)} (${escapeHtml(d.property_b_name || "")})`
          : `#${escapeHtml(d.property_a)} (${escapeHtml(d.property_a_name || "")})`;
        out.innerHTML = `
          <div class="summary-note-tight">Pair view: <strong>${pairHeading}</strong></div>
          ${renderDexSellsTable(d.dex_btc_sells)}
          ${renderMetaDexOrdersTable(`MetaDEx Asks (Selling #${propA})`, d.asks)}
          ${propB ? renderMetaDexOrdersTable(`MetaDEx Bids (Selling #${propB} for #${propA})`, d.bids) : ""}
        `;
      } else {
        out.innerHTML = `
          <div class="summary-note-tight">Live offers: <strong>${escapeHtml(d.dex_btc_count || 0)}</strong> native BTC DEx sell(s) &middot; <strong>${escapeHtml(d.metadex_market_count || 0)}</strong> MetaDEx market(s).</div>
          ${renderDexSellsTable(d.dex_btc_sells)}
          ${renderMetaDexMarketsTable(d.metadex_markets)}
        `;
      }
    }

    form.addEventListener("submit", loadOrderbook);
    loadOrderbook();
  }

  function route() {
    const h = location.hash || "";
    const p = location.pathname || "";
    const qp = new URLSearchParams(location.search || "").get("q");
    const q = qp ? qp.trim() : "";
    let m;
    if ((m = h.match(/^#\/tx\/([0-9a-fA-F]{64})/)) || (m = p.match(/^\/tx\/([0-9a-fA-F]{64})$/))) {
      showTx(m[1]);
    } else if ((m = h.match(/^#\/address\/([a-zA-Z0-9]+)/)) || (m = p.match(/^\/address\/([a-zA-Z0-9]+)$/))) {
      showAddress(m[1]);
    } else if (q && /^[0-9a-fA-F]{64}$/.test(q)) {
      const input = document.getElementById("q");
      if (input) input.value = q;
      showTx(q);
    } else if (q && /^[a-zA-Z0-9]{14,120}$/.test(q)) {
      const input = document.getElementById("q");
      if (input) input.value = q;
      showAddress(q);
    } else {
      currentTarget = "";
      highlightActiveFeatured();
      const out = document.getElementById("out");
      if (out) out.innerHTML = "";
    }
  }

  function init() {
    initTheme();
    initPegSimulator();
    initProxyPorVerifier();
    initDexOrderbook();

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

    const menuBtn = document.getElementById("btn-menu");
    const drawer = document.getElementById("mobile-drawer");
    if (menuBtn && drawer) {
      menuBtn.addEventListener("click", () => {
        const open = drawer.classList.toggle("open");
        menuBtn.setAttribute("aria-expanded", String(open));
      });
      drawer.querySelectorAll("a").forEach((link) => {
        link.addEventListener("click", () => {
          drawer.classList.remove("open");
          menuBtn.setAttribute("aria-expanded", "false");
        });
      });
      document.addEventListener("keydown", (ev) => {
        if (ev.key === "Escape" && drawer.classList.contains("open")) {
          drawer.classList.remove("open");
          menuBtn.setAttribute("aria-expanded", "false");
          menuBtn.focus();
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
