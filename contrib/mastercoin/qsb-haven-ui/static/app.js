(() => {
  "use strict";

  // Zero localStorage / sessionStorage usage by design: session CSRF token lives in memory only.
  const tokenMeta = document.querySelector('meta[name="haven-token"]');
  const HAVEN_TOKEN = tokenMeta ? tokenMeta.getAttribute("content") : "";

  let state = null;
  let selectedVaultId = null;
  let selectedWalletId = null;
  let selectedTrancheId = null;

  const $ = (id) => document.getElementById(id);

  function showToast(msg, isErr = false) {
    const el = $("toast");
    el.textContent = msg;
    el.className = isErr ? "toast err" : "toast";
    clearTimeout(showToast._t);
    showToast._t = setTimeout(() => el.classList.add("hidden"), 5400);
  }

  async function apiGet(path) {
    const res = await fetch(path, { cache: "no-store" });
    const data = await res.json();
    if (!res.ok || !data.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  async function apiPost(path, body) {
    const res = await fetch(path, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Haven-Token": HAVEN_TOKEN,
      },
      body: JSON.stringify(body),
    });
    const data = await res.json();
    if (!res.ok || !data.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  function switchView(viewName) {
    document.querySelectorAll(".view").forEach((v) => v.classList.remove("active"));
    document.querySelectorAll(".nav-btn").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".tab-card").forEach((t) => t.classList.remove("active"));
    const target = $(`view-${viewName}`);
    if (target) target.classList.add("active");
    const btn = document.querySelector(`.nav-btn[data-view="${viewName}"]`);
    if (btn) btn.classList.add("active");
    const tab = document.querySelector(`.tab-card[data-view="${viewName}"]`);
    if (tab) tab.classList.add("active");
  }

  function formatConservationHtml(c, regime) {
    return `
      <div><strong>Regime:</strong> <span class="badge ${regime === "OPEN" ? "emerald" : regime === "FROZEN_STAGING" ? "warn" : "danger"}">${regime}</span></div>
      <div><strong>Verified Locked L1 Sats:</strong> ${c.verified_locked_sats.toLocaleString()} sats</div>
      <div><strong>Total Minted sBTC-MC:</strong> ${c.total_minted_sats.toLocaleString()} sats</div>
      <div><strong>Transparent sBTC-MC:</strong> ${c.transparent_sats_supply.toLocaleString()} sats</div>
      <div><strong>Shielded Pool sBTC-MC:</strong> ${c.shielded_pool_supply.toLocaleString()} sats</div>
      <div><strong>I4'' Conservation:</strong> <span class="badge ${c.conservation_invariant_ok ? "emerald" : "danger"}">${c.conservation_invariant_ok ? "EXACT (0 ORACLES)" : "CHECK"}</span></div>
    `;
  }

  function renderProfileDesc() {
    if (!state) return;
    const p = state.profiles[$("qsb-profile").value];
    $("qsb-profile-desc").textContent = p
      ? `${p.plain_summary} Recommended --max-trials: ${p.recommended_max_trials.toLocaleString()} (20x expected).`
      : "";
  }

  function populateWalletSelects(wallets) {
    if (wallets.length && (!selectedWalletId || !wallets.some((w) => w.wallet_id === selectedWalletId))) {
      selectedWalletId = wallets[wallets.length - 1].wallet_id;
    }
    ["enter-wallet-select", "haven-wallet-select", "exit-wallet-select"].forEach((id) => {
      const sel = $(id);
      if (!sel) return;
      sel.innerHTML = "";
      if (!wallets.length) {
        const opt = document.createElement("option");
        opt.value = "";
        opt.textContent = "No Signet Haven wallet yet — click Create";
        sel.appendChild(opt);
        return;
      }
      wallets.forEach((w) => {
        const opt = document.createElement("option");
        opt.value = w.wallet_id;
        opt.textContent = `${w.label} (${w.network} · ${w.sbtc_shielded_balance.toLocaleString()} sBTC shielded · v${w.state_version})`;
        opt.selected = w.wallet_id === selectedWalletId;
        sel.appendChild(opt);
      });
    });
  }

  function renderEnterHaven() {
    if (!state) return;
    const b = state.vault_bridge;
    const c = b.conservation;
    $("enter-conservation-box").innerHTML = formatConservationHtml(c, b.regime);

    // Populate optional source #65 PQSB vault selector
    const srcSel = $("enter-source-pqsb");
    const prevSrc = srcSel.value;
    srcSel.innerHTML = '<option value="">Direct L1 BTC Deposit (default)</option>';
    (state.vaults || [])
      .filter((v) => v.status !== "BURNED" && v.network !== "mainnet")
      .forEach((v) => {
        const opt = document.createElement("option");
        opt.value = v.vault_id;
        opt.textContent = `Sweep PQSB Vault: ${v.label} (${v.p2sh_address.slice(0, 12)}...)`;
        opt.selected = v.vault_id === prevSrc;
        srcSel.appendChild(opt);
      });

    // Wallet backup status indicator on Tab 1
    const wallets = state.haven.wallets || [];
    const activeW = wallets.find((w) => w.wallet_id === selectedWalletId);
    if (activeW) {
      $("enter-wallet-badge-row").innerHTML = activeW.backup_up_to_date
        ? `<span class="badge emerald">BACKUP VERIFIED (v${activeW.state_version})</span> Ready to Mint &amp; Shield.`
        : `<span class="badge warn">BACKUP REQUIRED (v${activeW.state_version})</span> Take a verified backup before Shielding.`;
    } else {
      $("enter-wallet-badge-row").textContent = "Create a Signet Private Haven wallet first to receive shielded sBTC-MC.";
    }

    const tranches = b.tranches || [];
    if (!tranches.length) {
      $("enter-tranche-detail").classList.add("hidden");
      return;
    }
    $("enter-tranche-detail").classList.remove("hidden");
    if (!selectedTrancheId || !tranches.some((t) => t.tranche_id === selectedTrancheId)) {
      selectedTrancheId = tranches[tranches.length - 1].tranche_id;
    }
    const sel = $("enter-tranche-select");
    sel.innerHTML = "";
    tranches.forEach((t) => {
      const opt = document.createElement("option");
      opt.value = t.tranche_id;
      opt.textContent = `${t.label} (${t.amount_sats.toLocaleString()} sats · ${t.confirmations}/${t.min_confirmations} conf · ${t.status})`;
      opt.selected = t.tranche_id === selectedTrancheId;
      sel.appendChild(opt);
    });

    const t = tranches.find((x) => x.tranche_id === selectedTrancheId);
    $("t-addr").textContent = t.p2wsh_address;
    $("t-script").textContent = `${t.witness_script_bytes} B P2WSH · U_arb/U_iss ${t.u_arb_script_bytes} B`;
    $("t-quorum").textContent = `${t.arbiter_quorum} Arbiters + Issuer + Watchtower (${t.watchtower_armed ? "ARMED" : "PENDING"})`;
    $("t-status-badge").textContent = t.status;
    $("t-status-badge").className = t.status === "VERIFIED_ACTIVE" ? "badge emerald" : t.status === "STAGED" ? "badge warn" : "badge blue";

    const pct = Math.min(100, Math.round((t.confirmations / t.min_confirmations) * 100));
    $("t-conf-label").textContent = `${t.confirmations} / ${t.min_confirmations} confirmations`;
    $("t-conf-bar").style.width = `${pct}%`;

    if (t.verification_badge) {
      $("t-verified-badge").textContent = t.verification_badge;
      $("t-verified-badge").classList.remove("hidden");
    } else {
      $("t-verified-badge").classList.add("hidden");
    }

    $("t-qr-box").innerHTML = t.funding_qr_svg || '<div class="small muted">Funded</div>';
    $("t-bip21").textContent = t.bip21_uri || t.p2wsh_address;
    $("enter-mint-sats").value = String(t.amount_sats);
  }

  function renderVaultDetail() {
    const vaults = state ? state.vaults : [];
    const sel = $("qsb-vault-select");
    sel.innerHTML = "";
    if (!vaults.length) {
      $("qsb-vault-empty").classList.remove("hidden");
      $("qsb-vault-detail").classList.add("hidden");
      return;
    }
    $("qsb-vault-empty").classList.add("hidden");
    $("qsb-vault-detail").classList.remove("hidden");

    if (!selectedVaultId || !vaults.some((v) => v.vault_id === selectedVaultId)) {
      selectedVaultId = vaults[vaults.length - 1].vault_id;
    }
    vaults.forEach((v) => {
      const opt = document.createElement("option");
      opt.value = v.vault_id;
      opt.textContent = `${v.label} (${v.network} · ${v.profile} · ${v.status})`;
      opt.selected = v.vault_id === selectedVaultId;
      sel.appendChild(opt);
    });

    const v = vaults.find((x) => x.vault_id === selectedVaultId);
    $("v-addr").textContent = v.p2sh_address;
    $("v-status").textContent = v.status;
    $("v-status").className = v.status === "BURNED" ? "badge danger" : v.status === "FUNDED_CONFIRMED" ? "badge emerald" : "badge blue";
    $("v-script").textContent = `${v.witness_script_len} B · ${v.witness_script_ops} ops (P2SH-P2WSH)`;
    $("v-sec").textContent = `~${v.at_rest_bits}-bit at rest · ${v.in_flight_bits}-bit in-flight`;

    const isBurned = v.status === "BURNED";
    $("v-burned-notice").classList.toggle("hidden", !isBurned);
    $("v-fund-area").classList.toggle("hidden", isBurned);
    $("mainnet-unlock-box").classList.toggle("hidden", v.network !== "mainnet");

    if (!isBurned) {
      $("v-qr-box").innerHTML = v.funding_qr_svg || "";
      $("v-bip21").textContent = v.bip21_uri || "";
      if (v.funding) {
        $("v-funding-status").textContent = `Funded ${v.funding.prev_sats.toLocaleString()} sats (${v.funding.prev_txid.slice(0, 12)}...:${v.funding.prev_vout}) · Confirmations: ${v.funding.confirmations} · MTP: ${v.funding.mtp}`;
      } else {
        $("v-funding-status").textContent = "Awaiting funding UTXO (Step 3 locked until >= 1 confirmation).";
      }
    }

    if (v.spend) {
      $("qsb-spend-result").classList.remove("hidden");
      $("qsb-spend-json").textContent = JSON.stringify(v.spend, null, 2);
    } else {
      $("qsb-spend-result").classList.add("hidden");
    }
  }

  function renderHaven() {
    if (!state) return;
    const h = state.haven;
    const b = state.vault_bridge;
    const c = b.conservation;
    const ts = h.turnstile;

    const banner = $("pay-backing-banner");
    banner.classList.remove("hidden");
    banner.innerHTML = `<strong>Backed 1:1 by Verified L1 Vaults:</strong> locked_sats = ${c.verified_locked_sats.toLocaleString()} sats · sBTC-MC transparent (${c.transparent_sats_supply.toLocaleString()}) + shielded (${c.shielded_pool_supply.toLocaleString()}) = ${c.total_minted_sats.toLocaleString()} sats · Regime: <strong>${b.regime}</strong>`;

    $("turnstile-box").innerHTML = `
      <div><strong>sBTC-MC (#2001) Locked:</strong> ${c.verified_locked_sats.toLocaleString()} sats</div>
      <div><strong>sBTC-MC (#2001) Shielded:</strong> ${c.shielded_pool_supply.toLocaleString()} sats</div>
      <div><strong>Asset #1 Reserve:</strong> ${ts.reserve.toLocaleString()}</div>
      <div><strong>Asset #1 Shielded:</strong> ${ts.shielded_supply.toLocaleString()}</div>
      <div><strong>Conservation:</strong> <span class="badge ${ts.conservation_invariant_ok && c.conservation_invariant_ok ? "emerald" : "danger"}">${ts.conservation_invariant_ok && c.conservation_invariant_ok ? "EXACT (I4'' OK)" : "VIOLATION"}</span></div>
    `;

    const wallets = h.wallets || [];
    if (!wallets.length) {
      $("haven-wallet-info").classList.add("hidden");
      $("h-qr-box").classList.add("hidden");
    } else {
      $("haven-wallet-info").classList.remove("hidden");
      $("h-qr-box").classList.remove("hidden");
      const w = wallets.find((x) => x.wallet_id === selectedWalletId) || wallets[wallets.length - 1];
      $("h-priv-addr").textContent = w.private_address;
      $("h-sbtc-shield-bal").textContent = w.sbtc_shielded_balance.toLocaleString();
      $("h-sbtc-trans-bal").textContent = w.sbtc_transparent_balance.toLocaleString();
      $("h-trans-bal").textContent = w.transparent_balance.toLocaleString();
      $("h-shield-bal").textContent = w.shielded_balance.toLocaleString();
      $("h-ver").textContent = String(w.state_version);
      $("h-qr-box").innerHTML = w.private_qr_svg || "";
      const bdg = $("h-backup-badge");
      if (w.backup_up_to_date) {
        bdg.textContent = `BACKUP VERIFIED (v${w.state_version})`;
        bdg.className = "badge emerald";
      } else {
        bdg.textContent = `BACKUP REQUIRED BEFORE SEND (v${w.state_version})`;
        bdg.className = "badge warn";
      }
    }

    const list = $("settlements-list");
    list.innerHTML = "";
    const settlements = h.settlements || [];
    if (!settlements.length) {
      list.innerHTML = '<div class="muted small">No Taproot commit+reveal settlements yet. Enter Haven in Tab 1 or Shield above to begin.</div>';
      return;
    }
    settlements.slice().reverse().forEach((s) => {
      const card = document.createElement("div");
      card.className = "subpanel";
      card.innerHTML = `
        <div class="row-between">
          <strong>${s.mode} · ${s.amount.toLocaleString()} units (Asset #${s.asset_id})</strong>
          <span class="badge ${s.status === "REVEAL_PREFLIGHT_PASSED" ? "emerald" : "blue"}">${s.status}</span>
        </div>
        <div class="small muted mt-8">
          Plonky3 STARK: ${s.stark_telemetry.prove_time_ms} ms prove · ${s.stark_telemetry.proof_bytes.toLocaleString()} B (&le; ${s.stark_telemetry.max_proof_bytes.toLocaleString()} B) · ${s.stark_telemetry.pq_soundness_bits}-bit PQ FRI · 0 grinding
        </div>
        <div class="small mt-8">
          1) Commit TX: <code>${s.commit_tx.txid.slice(0, 16)}...</code> (confs: ${s.commit_confirmations}) &rarr;
          2) Reveal TX: <code>${s.reveal_tx.txid.slice(0, 16)}...</code> (${s.reveal_tx.unlocked ? "UNLOCKED" : "LOCKED until commit >= 1 conf"})
        </div>
      `;
      const actions = document.createElement("div");
      actions.className = "actions";
      if (s.commit_confirmations < 1) {
        const btnC = document.createElement("button");
        btnC.className = "btn primary";
        btnC.textContent = "Confirm Commit TX (1 Block)";
        btnC.onclick = async () => {
          try {
            await apiPost("/api/v1/haven/confirm-commit", { settlement_id: s.settlement_id, confirmations: 1 });
            showToast("Commit confirmed (1 conf); reveal_tx unlocked.");
            await refresh();
          } catch (e) { showToast(e.message, true); }
        };
        actions.appendChild(btnC);
      }
      if (s.status !== "REVEAL_PREFLIGHT_PASSED") {
        const btnR = document.createElement("button");
        btnR.className = "btn emerald";
        btnR.textContent = "Run Reveal testmempoolaccept & Settle";
        btnR.onclick = async () => {
          try {
            await apiPost("/api/v1/haven/settle-reveal", { settlement_id: s.settlement_id });
            showToast("Reveal pre-flight passed and settled (broadcast: false).");
            await refresh();
          } catch (e) { showToast(e.message, true); }
        };
        actions.appendChild(btnR);
      }
      if (s.note_packet) {
        const btnCopy = document.createElement("button");
        btnCopy.className = "btn";
        btnCopy.textContent = "Load .pctx into Import Box";
        btnCopy.onclick = () => {
          $("h-import-packet").value = JSON.stringify(s.note_packet, null, 2);
          showToast("Loaded .pctx note packet into Import box. Switch to recipient wallet and click Import.");
        };
        actions.appendChild(btnCopy);
      }
      card.appendChild(actions);
      list.appendChild(card);
    });
  }

  function renderExitEpochs() {
    if (!state) return;
    const list = $("epochs-list");
    list.innerHTML = "";
    const epochs = state.vault_bridge.epochs || [];
    if (!epochs.length) {
      list.innerHTML = '<div class="muted small">No redemption epochs yet. Unshield sBTC-MC on the left to create a fresh #65 PQSB-SegWit cold vault and open an epoch.</div>';
      return;
    }
    epochs.slice().reverse().forEach((ep) => {
      const card = document.createElement("div");
      card.className = "subpanel";
      const badgeCls = ep.paid ? "emerald" : ep.status === "STAGED_AWAITING_CSV" ? "warn" : "blue";
      card.innerHTML = `
        <div class="row-between">
          <strong>Epoch #${ep.epoch_id} · ${ep.total_sats_owed.toLocaleString()} sats owed</strong>
          <span class="badge ${badgeCls}">${ep.status}</span>
        </div>
        <div class="small mt-8">
          Destination #65 PQSB Cold Vault: <code>${ep.destination_p2sh_address}</code> (<code>${ep.destination_pqsb_vault_id}</code>)
        </div>
        <div class="small muted mt-8">
          ${ep.payout_txid ? `Payout TX: ${ep.payout_txid.slice(0, 16)}... (${ep.payout_vsize} vB, broadcast: false)` : "Awaiting L1 payout (L1 COOP or Issuer-Absent L2 1008-CSV fallback)."}
        </div>
      `;
      const actions = document.createElement("div");
      actions.className = "actions";
      if (!ep.paid && ep.status === "AWAITING_PAYOUT") {
        const btnCoop = document.createElement("button");
        btnCoop.className = "btn emerald";
        btnCoop.textContent = "Execute L1 COOP Payout (Script-VM Verified)";
        btnCoop.onclick = async () => {
          try {
            await apiPost("/api/v1/bridge/execute-payout", { epoch_id: ep.epoch_id, path: "l1_coop" });
            showToast(`Epoch #${ep.epoch_id} paid via L1 COOP into fresh PQSB cold vault (broadcast: false).`);
            await refresh();
          } catch (e) { showToast(e.message, true); }
        };
        const btnL2 = document.createElement("button");
        btnL2.className = "btn";
        btnL2.textContent = "Stage Issuer-Absent L2 Fallback (1008 CSV)";
        btnL2.onclick = async () => {
          try {
            await apiPost("/api/v1/bridge/execute-payout", { epoch_id: ep.epoch_id, path: "l2_arb_fallback", advance_csv_blocks: false });
            showToast(`Epoch #${ep.epoch_id} staged via TxStage_arb (CSV 1008 blocks active).`);
            await refresh();
          } catch (e) { showToast(e.message, true); }
        };
        actions.appendChild(btnCoop);
        actions.appendChild(btnL2);
      } else if (ep.status === "STAGED_AWAITING_CSV") {
        const btnRel = document.createElement("button");
        btnRel.className = "btn primary";
        btnRel.textContent = "Advance 1008 CSV Blocks & Complete U1_arb Release";
        btnRel.onclick = async () => {
          try {
            await apiPost("/api/v1/bridge/complete-l2-release", { epoch_id: ep.epoch_id, advance_blocks: 1008 });
            showToast(`Epoch #${ep.epoch_id} completed via L2 U1_arb release into PQSB cold vault (broadcast: false).`);
            await refresh();
          } catch (e) { showToast(e.message, true); }
        };
        actions.appendChild(btnRel);
      }
      card.appendChild(actions);
      list.appendChild(card);
    });
  }

  function renderSecurityDrawer() {
    if (!state) return;
    const b = state.vault_bridge;
    $("sec-vault-health").innerHTML = formatConservationHtml(b.conservation, b.regime);

    const pill = $("pill-regime");
    pill.textContent = `VAULT REGIME: ${b.regime} · 0 ORACLES`;
    pill.className = b.regime === "OPEN" ? "pill regime-open" : b.regime === "FROZEN_STAGING" ? "pill regime-frozen" : "pill regime-stale";

    const list = $("sec-tranches-list");
    list.innerHTML = "";
    const tranches = b.tranches || [];
    if (!tranches.length) {
      list.innerHTML = '<div class="muted small">No P2WSH tranches created yet.</div>';
    } else {
      tranches.forEach((t) => {
        const row = document.createElement("div");
        row.className = "subpanel";
        row.innerHTML = `
          <div class="row-between">
            <strong>${t.tranche_id} · ${t.amount_sats.toLocaleString()} sats</strong>
            <span class="badge ${t.status === "VERIFIED_ACTIVE" ? "emerald" : "blue"}">${t.status}</span>
          </div>
          <div class="small muted mt-8">
            Address: <code>${t.p2wsh_address}</code> · Confs: ${t.confirmations}/${t.min_confirmations} · Watchtower: ${t.watchtower_armed ? "ARMED" : "PENDING"} · Fresh Per-Tranche Keys: YES
          </div>
        `;
        if (t.status === "VERIFIED_ACTIVE" && t.watchtower_armed) {
          const actions = document.createElement("div");
          actions.className = "actions";
          const btnDrill = document.createElement("button");
          btnDrill.className = "btn";
          btnDrill.textContent = "Run Watchtower Clawback Drill (L3 -> FROZEN -> TxClaw -> OPEN)";
          btnDrill.onclick = async () => {
            try {
              const res = await apiPost("/api/v1/bridge/watchtower-drill", { tranche_id: t.tranche_id });
              showToast(`Watchtower W vetoed rogue staging (${res.regime_during_stage} -> ${res.regime_after_clawback}, broadcast: false).`);
              await refresh();
            } catch (e) { showToast(e.message, true); }
          };
          actions.appendChild(btnDrill);
          row.appendChild(actions);
        }
        list.appendChild(row);
      });
    }

    $("evidence-log-box").textContent = (b.evidence_log && b.evidence_log.length)
      ? JSON.stringify(b.evidence_log, null, 2)
      : "No vault spend evidence events recorded yet.";

    const merged = [
      ...(state.qsb_audit_log || []),
      ...(state.haven.audit_log || []),
      ...(b.audit_log || []),
    ].sort((a, b2) => (a.ts < b2.ts ? 1 : -1));
    $("audit-log-box").textContent = merged.length
      ? JSON.stringify(merged, null, 2)
      : "No actions logged yet.";
  }

  async function refresh() {
    state = await apiGet("/api/v1/status");
    $("security-banner-text").textContent = state.pqsb_security_banner;
    $("pill-mode").textContent = `${state.mode.toUpperCase()} (${state.default_network.toUpperCase()}) · MAINNET LOCKED`;
    populateWalletSelects(state.haven.wallets || []);
    renderProfileDesc();
    renderEnterHaven();
    renderVaultDetail();
    renderHaven();
    renderExitEpochs();
    renderSecurityDrawer();
  }

  // Navigation wiring (sidebar + persistent 3-tab strip + overview jump buttons)
  document.querySelectorAll(".nav-btn, .tab-card").forEach((b) => {
    b.addEventListener("click", () => switchView(b.dataset.view));
  });
  document.querySelectorAll("[data-jump]").forEach((b) => {
    b.addEventListener("click", () => switchView(b.dataset.jump));
  });

  $("qsb-profile").addEventListener("change", renderProfileDesc);
  $("qsb-vault-select").addEventListener("change", (e) => {
    selectedVaultId = e.target.value;
    $("qsb-preview-box").classList.add("hidden");
    renderVaultDetail();
  });
  $("enter-tranche-select").addEventListener("change", (e) => {
    selectedTrancheId = e.target.value;
    renderEnterHaven();
  });
  ["enter-wallet-select", "haven-wallet-select", "exit-wallet-select"].forEach((id) => {
    $(id).addEventListener("change", (e) => {
      selectedWalletId = e.target.value;
      renderEnterHaven();
      renderHaven();
    });
  });

  // Tab 1 (Enter Haven) handlers
  $("btn-bridge-create").addEventListener("click", async () => {
    try {
      const res = await apiPost("/api/v1/bridge/create-tranche", {
        label: $("enter-tranche-label").value,
        network: $("enter-network").value,
        amount_sats: Number($("enter-tranche-sats").value),
        source_pqsb_vault_id: $("enter-source-pqsb").value || null,
      });
      selectedTrancheId = res.tranche.tranche_id;
      showToast(`Created fresh P2WSH tranche ${res.tranche.p2wsh_address} (0 pubkeys at rest).`);
      await refresh();
    } catch (e) { showToast(e.message, true); }
  });

  $("btn-bridge-deposit-0").addEventListener("click", async () => {
    try {
      await apiPost("/api/v1/bridge/deposit-tranche", { tranche_id: selectedTrancheId, confirmations: 0 });
      showToast("Simulated 0/6 deposit. Watchtower pre-signed package verified; minting locked until 6/6.");
      await refresh();
    } catch (e) { showToast(e.message, true); }
  });

  $("btn-bridge-confirm-3").addEventListener("click", async () => {
    try {
      await apiPost("/api/v1/bridge/confirm-tranche", { tranche_id: selectedTrancheId, confirmations: 3 });
      showToast("Tranche at 3/6 confirmations (minting still locked until 6/6).");
      await refresh();
    } catch (e) { showToast(e.message, true); }
  });

  $("btn-bridge-confirm-6").addEventListener("click", async () => {
    try {
      await apiPost("/api/v1/bridge/confirm-tranche", { tranche_id: selectedTrancheId, confirmations: 6 });
      showToast("Vault Verified at 6/6 confirmations: 0 Keys Exposed · Watchtower Armed · 0 Oracles.");
      await refresh();
    } catch (e) { showToast(e.message, true); }
  });

  $("btn-enter-quick-wallet").addEventListener("click", async () => {
    try {
      const res = await apiPost("/api/v1/haven/keygen", { label: "Signet Private Haven", network: "signet" });
      selectedWalletId = res.wallet.wallet_id;
      showToast(`Created Signet Private Haven wallet (${res.wallet.private_address.slice(0, 16)}...).`);
      await refresh();
    } catch (e) { showToast(e.message, true); }
  });

  $("btn-enter-backup").addEventListener("click", async () => {
    try {
      if (!selectedWalletId) throw new Error("Create a Signet Haven wallet first");
      const res = await apiPost("/api/v1/haven/backup", { wallet_id: selectedWalletId });
      showToast(`Verified local backup saved (sha256=${res.backup.sha256.slice(0, 12)}...).`);
      await refresh();
    } catch (e) { showToast(e.message, true); }
  });

  $("btn-enter-mint-shield").addEventListener("click", async () => {
    try {
      if (!selectedTrancheId) throw new Error("Create and confirm a P2WSH tranche to 6/6 first");
      if (!selectedWalletId) throw new Error("Create a Signet Haven wallet first");
      await apiPost("/api/v1/bridge/enter-haven", {
        tranche_id: selectedTrancheId,
        wallet_id: selectedWalletId,
        amount_sats: Number($("enter-mint-sats").value),
        auto_shield: true,
      });
      showToast("Minted 1:1 sBTC-MC & shielded into Plonky3 STARK Haven (~88 ms, broadcast: false).");
      await refresh();
    } catch (e) { showToast(e.message, true); }
  });

  // Tab 3 (Exit to Cold Vault) handlers
  $("btn-exit-backup").addEventListener("click", async () => {
    try {
      if (!selectedWalletId) throw new Error("Create a Signet Haven wallet first");
      const res = await apiPost("/api/v1/haven/backup", { wallet_id: selectedWalletId });
      showToast(`Verified local backup saved (sha256=${res.backup.sha256.slice(0, 12)}...).`);
      await refresh();
    } catch (e) { showToast(e.message, true); }
  });

  $("btn-exit-start").addEventListener("click", async () => {
    try {
      if (!selectedWalletId) throw new Error("Select a Private Haven wallet first");
      const res = await apiPost("/api/v1/bridge/exit-to-cold-vault", {
        wallet_id: selectedWalletId,
        amount_sats: Number($("exit-amount-sats").value),
        acknowledge_privacy_downgrade: $("exit-privacy-ack").checked,
        pqsb_profile: $("exit-pqsb-profile").value,
        new_vault_label: $("exit-vault-label").value,
      });
      $("exit-privacy-ack").checked = false;
      showToast(`Opened Redemption Epoch #${res.epoch.epoch_id} targeting fresh PQSB vault ${res.destination_vault.p2sh_address}.`);
      await refresh();
    } catch (e) { showToast(e.message, true); }
  });

  // Standalone QSB handlers
  $("btn-qsb-create").addEventListener("click", async () => {
    try {
      const res = await apiPost("/api/v1/qsb/create", {
        label: $("qsb-label").value,
        network: $("qsb-network").value,
        profile: $("qsb-profile").value,
      });
      selectedVaultId = res.vault.vault_id;
      $("qsb-preview-box").classList.add("hidden");
      showToast(`Created vault ${res.vault.p2sh_address} (seed stored locally in OS file).`);
      await refresh();
    } catch (e) { showToast(e.message, true); }
  });

  $("btn-qsb-bench").addEventListener("click", async () => {
    try {
      const res = await apiPost("/api/v1/qsb/bench", { profile: $("qsb-profile").value });
      $("qsb-bench-out").textContent = JSON.stringify(res.bench, null, 2);
      $("qsb-bench-out").classList.remove("hidden");
      showToast("Non-burning grind benchmark complete.");
      await refresh();
    } catch (e) { showToast(e.message, true); }
  });

  $("btn-qsb-fund-0").addEventListener("click", async () => {
    try {
      await apiPost("/api/v1/qsb/fund", {
        vault_id: selectedVaultId,
        prev_sats: Number($("qsb-fund-sats").value),
        confirmations: 0,
      });
      showToast("Recorded 0-conf deposit. Step 3 remains locked until >= 1 confirmation.");
      await refresh();
    } catch (e) { showToast(e.message, true); }
  });

  $("btn-qsb-confirm-1").addEventListener("click", async () => {
    try {
      await apiPost("/api/v1/qsb/confirm", { vault_id: selectedVaultId, confirmations: 1 });
      showToast("Vault funding confirmed (1 conf). Step 3 unlocked.");
      await refresh();
    } catch (e) { showToast(e.message, true); }
  });

  $("btn-qsb-fill-sample").addEventListener("click", () => {
    $("qsb-recipient").value = "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn";
  });

  function collectSpendPayload() {
    return {
      vault_id: selectedVaultId,
      recipient_address: $("qsb-recipient").value.trim(),
      recipient_sats: Number($("qsb-recipient-sats").value),
      change_address: $("qsb-change-addr").value.trim() || "AUTO",
      change_sats: Number($("qsb-change-sats").value),
      grind_mode: $("qsb-grind-mode").value,
      mainnet_unlocked: $("qsb-mainnet-unlock").checked,
      mainnet_confirmation: $("qsb-mainnet-phrase").value.trim(),
      confirm_irreversible_burn: $("qsb-burn-ack").checked,
    };
  }

  $("btn-qsb-preview").addEventListener("click", async () => {
    try {
      const res = await apiPost("/api/v1/qsb/preview-spend", collectSpendPayload());
      $("qsb-preview-json").textContent = JSON.stringify(res.preview, null, 2);
      $("qsb-preview-box").classList.remove("hidden");
      showToast("Pre-burn safety checklist PASSED.");
    } catch (e) {
      $("qsb-preview-box").classList.add("hidden");
      showToast(e.message, true);
    }
  });

  $("btn-qsb-spend").addEventListener("click", async () => {
    try {
      const res = await apiPost("/api/v1/qsb/spend", collectSpendPayload());
      $("qsb-preview-box").classList.add("hidden");
      $("qsb-burn-ack").checked = false;
      showToast(`Lock BURNED & spend built (${res.vault.spend.txid.slice(0, 12)}..., broadcast=false).`);
      await refresh();
    } catch (e) { showToast(e.message, true); }
  });

  // Tab 2 (Pay Privately) handlers
  $("btn-haven-keygen").addEventListener("click", async () => {
    try {
      const res = await apiPost("/api/v1/haven/keygen", {
        label: $("haven-label").value,
        network: $("haven-network").value,
      });
      selectedWalletId = res.wallet.wallet_id;
      showToast(`Created Private Haven wallet (${res.wallet.private_address.slice(0, 16)}...).`);
      await refresh();
    } catch (e) { showToast(e.message, true); }
  });

  $("btn-haven-backup").addEventListener("click", async () => {
    try {
      if (!selectedWalletId) throw new Error("Create a Private Haven wallet first");
      const res = await apiPost("/api/v1/haven/backup", { wallet_id: selectedWalletId });
      showToast(`Verified local backup saved (sha256=${res.backup.sha256.slice(0, 12)}...).`);
      await refresh();
    } catch (e) { showToast(e.message, true); }
  });

  $("btn-h-shield").addEventListener("click", async () => {
    try {
      if (!selectedWalletId) throw new Error("Create a Private Haven wallet first");
      await apiPost("/api/v1/haven/shield", {
        wallet_id: selectedWalletId,
        asset_id: Number($("h-asset-id").value),
        amount: Number($("h-shield-amt").value),
      });
      showToast("Shield STARK proved (~88 ms). Confirm Commit TX to unlock Reveal TX.");
      await refresh();
    } catch (e) { showToast(e.message, true); }
  });

  $("btn-h-xfer").addEventListener("click", async () => {
    try {
      if (!selectedWalletId) throw new Error("Create a Private Haven wallet first");
      await apiPost("/api/v1/haven/transfer", {
        wallet_id: selectedWalletId,
        asset_id: Number($("h-asset-id").value),
        to_private_address: $("h-xfer-to").value.trim(),
        amount: Number($("h-xfer-amt").value),
      });
      showToast("Private Transfer STARK proved (~88 ms, 0 grinding). Note packet exported.");
      await refresh();
    } catch (e) { showToast(e.message, true); }
  });

  $("btn-h-import").addEventListener("click", async () => {
    try {
      if (!selectedWalletId) throw new Error("Select a recipient Private Haven wallet first");
      const packet = JSON.parse($("h-import-packet").value);
      await apiPost("/api/v1/haven/import-note", { wallet_id: selectedWalletId, packet });
      showToast("Imported private note packet into active wallet.");
      await refresh();
    } catch (e) { showToast(e.message, true); }
  });

  $("btn-h-unshield").addEventListener("click", async () => {
    try {
      if (!selectedWalletId) throw new Error("Create a Private Haven wallet first");
      await apiPost("/api/v1/haven/unshield", {
        wallet_id: selectedWalletId,
        asset_id: Number($("h-asset-id").value),
        unshield_pubkey33: $("h-unshield-pk").value.trim(),
        amount: Number($("h-unshield-amt").value),
        acknowledge_privacy_downgrade: $("h-unshield-ack").checked,
      });
      showToast("Unshield STARK proved; turnstile conservation verified.");
      await refresh();
    } catch (e) { showToast(e.message, true); }
  });

  $("btn-audit-bundle").addEventListener("click", async () => {
    try {
      const parsed = JSON.parse($("audit-bundle-input").value);
      const res = await apiPost("/api/v1/qsb/audit-bundle", { bundle: parsed });
      $("audit-bundle-out").textContent = JSON.stringify(res.audit, null, 2);
      $("audit-bundle-out").classList.remove("hidden");
      showToast(res.audit.message);
      await refresh();
    } catch (e) {
      $("audit-bundle-out").textContent = `REJECTED: ${e.message}`;
      $("audit-bundle-out").classList.remove("hidden");
      showToast(e.message, true);
    }
  });

  refresh().catch((e) => showToast(e.message, true));
})();
