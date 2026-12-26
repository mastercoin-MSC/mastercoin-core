// <mastercoin-pay> — Zero-dependency embeddable merchant checkout web component.
// Usage:
//   <script type="module" src="./pay-widget.mjs"></script>
//   <mastercoin-pay recipient="msc1..." asset="31" amount="2500000000" rails="btc,xmr,arb-usdt,sol,ln" wasm="./mastercoin_wasm.wasm"></mastercoin-pay>

import { MastercoinSdk } from "./index.mjs";

export class MastercoinPayElement extends (globalThis.HTMLElement || class {}) {
  static get observedAttributes() {
    return ["recipient", "asset", "amount", "rails", "clearinghouse", "label", "memo", "wasm"];
  }

  async connectedCallback() {
    if (!this.shadowRoot && this.attachShadow) {
      this.attachShadow({ mode: "open" });
    }
    await this._render();
  }

  async attributeChangedCallback() {
    if (this.isConnected) await this._render();
  }

  async _render() {
    if (!this.shadowRoot) return;
    const recipient = (this.getAttribute("recipient") || "").trim();
    const asset = Number(this.getAttribute("asset") || "1");
    const amount = Number(this.getAttribute("amount") || "0");
    const rails = this.getAttribute("rails") || "btc,xmr,arb-usdt,sol,ln";
    const clearinghouse = this.getAttribute("clearinghouse") || "";
    const label = this.getAttribute("label") || "Mastercoin Checkout";
    const memo = this.getAttribute("memo") || "";
    const wasmUrl = this.getAttribute("wasm") || "./mastercoin_wasm.wasm";

    const root = this.shadowRoot;
    root.innerHTML = "";
    const style = document.createElement("style");
    style.textContent = `
      .mc-card{font-family:system-ui,sans-serif;background:#0d213d;color:#eef6ff;border:1px solid #1e3a5f;border-radius:12px;padding:14px;max-width:420px}
      .mc-title{font-weight:700;font-size:15px;margin:0 0 6px}
      .mc-meta{font-size:12px;color:#93b4d4;margin:0 0 10px}
      .mc-uri{font-family:monospace;font-size:11px;background:#06101f;padding:8px;border-radius:8px;word-break:break-all;margin-bottom:10px}
      .mc-row{display:flex;gap:8px;flex-wrap:wrap}
      .mc-btn{background:linear-gradient(135deg,#016fa2,#084987);color:#fff;border:1px solid #38bdf8;border-radius:8px;padding:8px 12px;font-weight:600;cursor:pointer;text-decoration:none;font-size:13px}
      .mc-err{color:#fca5a5;font-size:12px}
    `;
    root.appendChild(style);

    const card = document.createElement("div");
    card.className = "mc-card";
    const title = document.createElement("div");
    title.className = "mc-title";
    title.textContent = `${label} · Zero-Tollman Pay`;
    card.appendChild(title);

    try {
      const sdk = await MastercoinSdk.fromUrl(wasmUrl);
      const cls = sdk.validateAddress(recipient);
      if (!cls.valid) {
        throw new Error(cls.error || "invalid recipient address");
      }
      const built = sdk.buildPaymentUri({
        recipient,
        assetId: asset > 0 ? asset : undefined,
        amountAtomic: amount > 0 ? amount : undefined,
        rails,
        clearinghouse: clearinghouse || undefined,
        label,
        memo: memo || undefined,
      });

      const meta = document.createElement("div");
      meta.className = "mc-meta";
      meta.textContent = `${cls.label} · Accepted rails: ${rails}`;
      card.appendChild(meta);

      const uriBox = document.createElement("div");
      uriBox.className = "mc-uri";
      uriBox.textContent = built.uri;
      card.appendChild(uriBox);

      const row = document.createElement("div");
      row.className = "mc-row";

      const openLink = document.createElement("a");
      openLink.className = "mc-btn";
      openLink.href = built.uri;
      openLink.textContent = "Open in Mastercoin Wallet";
      row.appendChild(openLink);

      const copyBtn = document.createElement("button");
      copyBtn.className = "mc-btn";
      copyBtn.type = "button";
      copyBtn.textContent = "Copy Payment URI";
      copyBtn.addEventListener("click", async () => {
        await navigator.clipboard.writeText(built.uri);
        copyBtn.textContent = "Copied!";
        setTimeout(() => { copyBtn.textContent = "Copy Payment URI"; }, 1500);
      });
      row.appendChild(copyBtn);
      card.appendChild(row);
    } catch (err) {
      const e = document.createElement("div");
      e.className = "mc-err";
      e.textContent = `Mastercoin Pay error: ${err?.message || err}`;
      card.appendChild(e);
    }
    root.appendChild(card);
  }
}

if (globalThis.customElements && !globalThis.customElements.get("mastercoin-pay")) {
  globalThis.customElements.define("mastercoin-pay", MastercoinPayElement);
}
