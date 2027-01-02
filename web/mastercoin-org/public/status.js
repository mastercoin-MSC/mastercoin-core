(function () {
  "use strict";
  const API = "https://signet-api.mastercoin.org/summary";
  const FAUCET_API = "https://signet.mastercoin.org/faucet/status";
  const $ = (id) => document.getElementById(id);

  function fmt(n) {
    return typeof n === "number" ? n.toLocaleString("en-US") : String(n ?? "—");
  }

  function fmtSbtc(sats) {
    if (typeof sats !== "number") return "—";
    return (sats / 1e8).toFixed(4) + " sBTC";
  }

  function addFeaturedRow(parent, label, txid, block) {
    const row = document.createElement("div");
    row.className = "status-row";

    const left = document.createElement("div");
    const title = document.createElement("strong");
    title.textContent = label || "Featured proof";
    left.appendChild(title);
    if (block) {
      const meta = document.createElement("div");
      meta.className = "kpi-sub";
      meta.textContent = "Block #" + fmt(block);
      left.appendChild(meta);
    }

    const link = document.createElement("a");
    link.href = "https://signet.mastercoin.org/?q=" + encodeURIComponent(txid);
    link.textContent = "Verify " + txid.slice(0, 12) + "… →";

    row.appendChild(left);
    row.appendChild(link);
    parent.appendChild(row);
  }

  function loadSignet() {
    $("st-note").textContent = "Querying " + API + "…";
    return fetch(API, { cache: "no-store" })
      .then((r) => {
        if (!r.ok) throw new Error("HTTP " + r.status);
        return r.json();
      })
      .then((d) => {
        const mc = d.mastercoin_core || {};
        const sp = d.shielded_pool || {};
        const byMode = sp.applied_by_mode || {};
        const modeStr = Object.entries(byMode)
          .map(([k, v]) => k + ": " + v)
          .join(" · ");

        $("st-tip").textContent = fmt(d.tip_height);
        const h = d.tip_hash || "";
        $("st-tip-hash").textContent = h ? h.slice(0, 12) + "…" + h.slice(-8) : d.network || "Public Signet";

        if (mc.available) {
          const behind = mc.blocks_behind_tip || 0;
          $("st-sync").textContent = mc.synced || behind <= 0 ? "Synced" : behind + " behind";
          $("st-build").textContent = mc.build || "Mastercoin Core #767";
        } else {
          $("st-sync").textContent = "Offline";
          $("st-build").textContent = "Verifier node unreachable";
        }

        $("st-mcpt").textContent = fmt(sp.applied_total);
        $("st-modes").textContent = modeStr || "No applied transfers yet";
        $("st-supply").textContent = ((sp.shielded_supply_by_property || {})["1"] || "0") + " MSC";
        $("st-note").textContent = "Live data fetched from " + API + " at " + new Date().toLocaleTimeString() + ".";

        const feat = $("st-featured");
        const items = [
          ...((d.featured && d.featured.shielded) || []),
          ...((d.featured && d.featured.qsb) || []),
          ...((d.featured && d.featured.musd) || []),
        ];
        if (feat && items.length) {
          feat.textContent = "";
          items.slice(0, 10).forEach((item) => {
            if (item && item.txid) addFeaturedRow(feat, item.label, item.txid, item.block);
          });
        }
      })
      .catch(() => {
        $("st-note").textContent = "Could not reach signet-api.mastercoin.org right now. Visit signet.mastercoin.org directly to check status.";
      });
  }

  let currentRefillAddr = "";

  function loadFaucet() {
    const note = $("ft-note");
    if (!note) return Promise.resolve();
    note.textContent = "Querying " + FAUCET_API + "…";
    return fetch(FAUCET_API, { cache: "no-store" })
      .then((r) => {
        if (!r.ok) throw new Error("HTTP " + r.status);
        return r.json();
      })
      .then((d) => {
        $("ft-avail").textContent = d.available ? "Available" : "Empty";
        $("ft-limit").textContent = d.limit || "Rate-limited public Signet faucet";
        $("ft-bal").textContent = fmtSbtc(d.wallet_balance_sats);
        $("ft-bal-sats").textContent = typeof d.wallet_balance_sats === "number"
          ? fmt(d.wallet_balance_sats) + " sats"
          : "Public Signet coins (no value)";
        $("ft-24h").textContent = typeof d.sent_last_24h_sats === "number"
          ? fmt(d.sent_last_24h_sats) + " sats"
          : "—";
        $("ft-cap").textContent = typeof d.daily_cap_sats === "number"
          ? "of " + fmt(d.daily_cap_sats) + " sats daily cap"
          : "Daily cap unavailable";
        $("ft-drip").textContent = typeof d.drip_sats === "number"
          ? fmt(d.drip_sats) + " sats"
          : "—";
        currentRefillAddr = typeof d.refill_address === "string" ? d.refill_address : "";
        $("ft-refill").textContent = currentRefillAddr || "Unavailable right now";
        const copyBtn = $("ft-copy-refill");
        if (copyBtn) copyBtn.disabled = !currentRefillAddr;
        note.textContent = "Live data fetched from " + FAUCET_API + " at " + new Date().toLocaleTimeString() + ".";
      })
      .catch(() => {
        $("ft-avail").textContent = "Offline";
        note.textContent = "Could not reach signet.mastercoin.org/faucet/status right now. Visit signet.mastercoin.org/faucet directly to check availability.";
      });
  }

  function refreshAll() {
    const btn = $("st-refresh");
    if (btn) {
      btn.disabled = true;
      btn.textContent = "Refreshing…";
    }
    Promise.allSettled([loadSignet(), loadFaucet()]).then(() => {
      if (btn) {
        btn.disabled = false;
        btn.textContent = "Refresh";
      }
    });
  }

  const refreshBtn = $("st-refresh");
  if (refreshBtn) refreshBtn.addEventListener("click", refreshAll);

  const copyRefillBtn = $("ft-copy-refill");
  if (copyRefillBtn) {
    copyRefillBtn.addEventListener("click", () => {
      if (!currentRefillAddr) return;
      const done = () => {
        const orig = copyRefillBtn.dataset.origLabel || copyRefillBtn.textContent;
        copyRefillBtn.dataset.origLabel = orig;
        copyRefillBtn.textContent = "Copied ✓";
        clearTimeout(copyRefillBtn._timer);
        copyRefillBtn._timer = setTimeout(() => {
          copyRefillBtn.textContent = orig;
        }, 1600);
      };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(currentRefillAddr).then(done, () => {});
      }
    });
  }

  loadSignet();
  loadFaucet();
})();
