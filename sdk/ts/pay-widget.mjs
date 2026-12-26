// <mastercoin-pay> — Zero-dependency embeddable merchant checkout web component.
// Usage:
//   <script type="module" src="./pay-widget.mjs"></script>
//   <mastercoin-pay recipient="msc1..." asset="31" amount="2500000000" rails="btc,xmr,arb-usdt,sol,ln" wasm="./mastercoin_wasm.wasm"></mastercoin-pay>

import { MastercoinSdk, parseU64Decimal } from "./index.mjs";

const U32_MAX = 0xffff_ffff;
const WIDGET_CSS = `
  .mc-card{font-family:system-ui,sans-serif;background:#0d213d;color:#eef6ff;border:1px solid #1e3a5f;border-radius:12px;padding:14px;max-width:420px}
  .mc-title{font-weight:700;font-size:15px;margin:0 0 6px}
  .mc-meta{font-size:12px;color:#93b4d4;margin:0 0 10px}
  .mc-uri{font-family:monospace;font-size:11px;background:#06101f;padding:8px;border-radius:8px;word-break:break-all;margin-bottom:10px}
  .mc-row{display:flex;gap:8px;flex-wrap:wrap}
  .mc-btn{background:linear-gradient(135deg,#016fa2,#084987);color:#fff;border:1px solid #38bdf8;border-radius:8px;padding:8px 12px;font-weight:600;cursor:pointer;text-decoration:none;font-size:13px}
  .mc-err{color:#fca5a5;font-size:12px}
`;

const _sdkCache = new Map();

/**
 * Validate and resolve the `wasm` attribute URL.
 * Restricts to same-origin relative/same-origin URLs by default so untrusted attributes
 * cannot point the widget at arbitrary third-party WASM binaries. Cross-origin `https:`
 * URLs require explicit `allowCrossOrigin = true`.
 */
export function resolveTrustedWasmUrl(
  rawUrl,
  {
    baseHref = globalThis.location?.href || "https://localhost/",
    allowCrossOrigin = false,
  } = {}
) {
  const candidate = (rawUrl || "./mastercoin_wasm.wasm").trim();
  if (!candidate || /[\x00-\x1f\x7f]/.test(candidate)) {
    throw new Error("Invalid wasm URL");
  }
  const base = new URL(baseHref);
  let resolved;
  try {
    resolved = new URL(candidate, base);
  } catch {
    throw new Error(`Malformed wasm URL: ${candidate}`);
  }
  if (resolved.protocol !== "https:" && resolved.protocol !== "http:") {
    throw new Error(`Refused unsupported wasm URL scheme: ${resolved.protocol}`);
  }
  if (resolved.origin !== base.origin) {
    if (!allowCrossOrigin) {
      throw new Error(
        `Refused cross-origin wasm URL (${resolved.origin}); set allow-cross-origin-wasm="true" to opt in`
      );
    }
    if (resolved.protocol !== "https:") {
      throw new Error("Cross-origin wasm URL must use https:");
    }
  }
  return resolved.href;
}

/**
 * Strictly enforce that a rendered payment link uses the canonical `mastercoin:` scheme
 * with no ASCII control characters (prevents `javascript:` / `data:` URI injection).
 */
export function assertMastercoinPaymentUri(uri) {
  if (typeof uri !== "string" || !uri.startsWith("mastercoin:") || /[\x00-\x1f\x7f]/.test(uri)) {
    throw new Error("Refused unsafe payment URI: expected canonical mastercoin: scheme");
  }
  return uri;
}

/**
 * Parse and strictly validate merchant checkout attributes so malformed `asset` or
 * `amount` values fail closed instead of silently producing a blank-amount invoice.
 */
export function parseWidgetAttributes(attrs) {
  const recipient = String(attrs.recipient ?? "").trim();
  if (!recipient) {
    throw new Error("missing required 'recipient' attribute");
  }

  let assetId = 1;
  const rawAsset = attrs.asset;
  if (rawAsset !== null && rawAsset !== undefined && String(rawAsset).trim() !== "") {
    const s = String(rawAsset).trim();
    if (!/^[1-9]\d*$/.test(s)) {
      throw new Error(`invalid 'asset' attribute '${s}': must be a positive integer`);
    }
    const n = Number(s);
    if (!Number.isSafeInteger(n) || n > U32_MAX) {
      throw new Error(`invalid 'asset' attribute '${s}': exceeds u32::MAX`);
    }
    assetId = n;
  }

  let amountAtomic;
  const rawAmount = attrs.amount;
  if (rawAmount !== null && rawAmount !== undefined && String(rawAmount).trim() !== "") {
    const s = String(rawAmount).trim();
    const parsed = parseU64Decimal(s, "amount");
    if (parsed === "0") {
      throw new Error("invalid 'amount' attribute '0': must be > 0 (omit attribute for open-amount checkout)");
    }
    amountAtomic = parsed;
  }

  const rails = (attrs.rails && String(attrs.rails).trim()) || "btc,xmr,arb-usdt,sol,ln";
  const clearinghouse = attrs.clearinghouse ? String(attrs.clearinghouse).trim() : "";
  const label = (attrs.label && String(attrs.label).trim()) || "Mastercoin Checkout";
  const memo = attrs.memo ? String(attrs.memo).trim() : "";
  const allowCrossOrigin = String(attrs.allowCrossOriginWasm || "").toLowerCase() === "true";

  return { recipient, assetId, amountAtomic, rails, clearinghouse, label, memo, allowCrossOrigin };
}

function loadCachedSdk(url, loader = MastercoinSdk.fromUrl) {
  if (!_sdkCache.has(url)) {
    const p = Promise.resolve()
      .then(() => loader(url))
      .catch((err) => {
        _sdkCache.delete(url);
        throw err;
      });
    _sdkCache.set(url, p);
  }
  return _sdkCache.get(url);
}

export function clearWidgetSdkCache() {
  _sdkCache.clear();
}

export class MastercoinPayElement extends (globalThis.HTMLElement || class {}) {
  static get observedAttributes() {
    return [
      "recipient",
      "asset",
      "amount",
      "rails",
      "clearinghouse",
      "label",
      "memo",
      "wasm",
      "allow-cross-origin-wasm",
    ];
  }

  constructor() {
    super();
    this._renderGen = 0;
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
    const gen = ++this._renderGen;
    const doc = this.ownerDocument || globalThis.document;
    const root = this.shadowRoot;

    const style = doc.createElement("style");
    style.textContent = WIDGET_CSS;

    const card = doc.createElement("div");
    card.className = "mc-card";
    const title = doc.createElement("div");
    title.className = "mc-title";
    const rawLabel = (this.getAttribute("label") || "").trim() || "Mastercoin Checkout";
    title.textContent = `${rawLabel} · Zero-Tollman Pay`;
    card.appendChild(title);

    try {
      const cfg = parseWidgetAttributes({
        recipient: this.getAttribute("recipient"),
        asset: this.getAttribute("asset"),
        amount: this.getAttribute("amount"),
        rails: this.getAttribute("rails"),
        clearinghouse: this.getAttribute("clearinghouse"),
        label: this.getAttribute("label"),
        memo: this.getAttribute("memo"),
        allowCrossOriginWasm: this.getAttribute("allow-cross-origin-wasm"),
      });

      const wasmUrl = resolveTrustedWasmUrl(this.getAttribute("wasm"), {
        allowCrossOrigin: cfg.allowCrossOrigin,
      });

      const sdk = this._sdkLoader
        ? await this._sdkLoader(wasmUrl)
        : await loadCachedSdk(wasmUrl);

      // Abort stale async render if a newer attribute update started while awaiting.
      if (gen !== this._renderGen || !this.isConnected) return;

      const cls = sdk.validateAddress(cfg.recipient);
      if (!cls.valid) {
        throw new Error(cls.error || "invalid recipient address");
      }

      const built = sdk.buildPaymentUri({
        recipient: cfg.recipient,
        assetId: cfg.assetId,
        amountAtomic: cfg.amountAtomic,
        rails: cfg.rails,
        clearinghouse: cfg.clearinghouse || undefined,
        label: cfg.label,
        memo: cfg.memo || undefined,
      });

      const safeUri = assertMastercoinPaymentUri(built.uri);

      const meta = doc.createElement("div");
      meta.className = "mc-meta";
      meta.textContent = `${cls.label} · Accepted rails: ${cfg.rails}`;
      card.appendChild(meta);

      const uriBox = doc.createElement("div");
      uriBox.className = "mc-uri";
      uriBox.textContent = safeUri;
      card.appendChild(uriBox);

      const row = doc.createElement("div");
      row.className = "mc-row";

      const openLink = doc.createElement("a");
      openLink.className = "mc-btn";
      openLink.href = safeUri;
      openLink.textContent = "Open in Mastercoin Wallet";
      row.appendChild(openLink);

      const copyBtn = doc.createElement("button");
      copyBtn.className = "mc-btn";
      copyBtn.type = "button";
      copyBtn.textContent = "Copy Payment URI";
      copyBtn.addEventListener("click", async () => {
        try {
          const clip = globalThis.navigator?.clipboard;
          if (!clip || typeof clip.writeText !== "function") {
            throw new Error("clipboard API unavailable");
          }
          await clip.writeText(safeUri);
          copyBtn.textContent = "Copied!";
        } catch {
          copyBtn.textContent = "Copy failed";
        }
        const timer = setTimeout(() => {
          copyBtn.textContent = "Copy Payment URI";
        }, 1500);
        if (typeof timer?.unref === "function") timer.unref();
      });
      row.appendChild(copyBtn);
      card.appendChild(row);
    } catch (err) {
      if (gen !== this._renderGen || !this.isConnected) return;
      const e = doc.createElement("div");
      e.className = "mc-err";
      e.textContent = `Mastercoin Pay error: ${err?.message || err}`;
      card.appendChild(e);
    }

    if (gen !== this._renderGen || !this.isConnected) return;
    if (typeof root.replaceChildren === "function") {
      root.replaceChildren(style, card);
    } else {
      while (root.firstChild) root.removeChild(root.firstChild);
      root.appendChild(style);
      root.appendChild(card);
    }
  }
}

if (globalThis.customElements && !globalThis.customElements.get("mastercoin-pay")) {
  globalThis.customElements.define("mastercoin-pay", MastercoinPayElement);
}
