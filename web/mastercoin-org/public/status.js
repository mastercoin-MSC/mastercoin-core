(function () {
  "use strict";
  const API = "https://signet-api.mastercoin.org/summary";
  const $ = (id) => document.getElementById(id);

  function fmt(n) {
    return typeof n === "number" ? n.toLocaleString("en-US") : String(n ?? "—");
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

  fetch(API, { cache: "no-store" })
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
})();
