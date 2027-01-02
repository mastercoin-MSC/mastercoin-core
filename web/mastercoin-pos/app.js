import {
  ATOMIC_DECIMALS,
  SUPPORTED_ASSET_CODES,
  buildPaymentUri,
  buildPosRecordTransferBundle,
  calculateInvoice,
  createOrderRecord,
  encodeQrMatrix,
  exportLedgerCsv,
  exportSelectiveReceipt,
  formatAtomicDisplay,
  formatAtomicToDecimal,
  getUndoWindowStatus,
  parseDecimalToAtomic,
  parsePaymentUri,
  splitInvoice,
  validateRecipientAddress,
  verifyPosRecordTransferBundle,
  voidOrder,
} from "./pos_engine.mjs";

const SVG_NS = "http://www.w3.org/2000/svg";

// Demo merchant SKU catalogs per settlement asset (all prices in exact atomic BigInt).
const CATALOG_BY_ASSET = Object.freeze({
  sUSDT: [
    { sku: "ESP-01", name: "Double Espresso", unitPriceAtomic: 450_000_000n },
    { sku: "MAT-02", name: "Sapphire Matcha Latte", unitPriceAtomic: 625_000_000n },
    { sku: "CRS-03", name: "Butter Croissant", unitPriceAtomic: 475_000_000n },
    { sku: "CBW-04", name: "Nitro Cold Brew", unitPriceAtomic: 550_000_000n },
    { sku: "MUG-05", name: "Ceramic Pour-Over Mug", unitPriceAtomic: 2400_000_000n },
    { sku: "BNS-06", name: "Single-Origin Beans (340g)", unitPriceAtomic: 1850_000_000n },
  ],
  mUSD: [
    { sku: "ESP-01", name: "Double Espresso", unitPriceAtomic: 450_000_000n },
    { sku: "MAT-02", name: "Sapphire Matcha Latte", unitPriceAtomic: 625_000_000n },
    { sku: "CRS-03", name: "Butter Croissant", unitPriceAtomic: 475_000_000n },
    { sku: "CBW-04", name: "Nitro Cold Brew", unitPriceAtomic: 550_000_000n },
    { sku: "MUG-05", name: "Ceramic Pour-Over Mug", unitPriceAtomic: 2400_000_000n },
    { sku: "BNS-06", name: "Single-Origin Beans (340g)", unitPriceAtomic: 1850_000_000n },
  ],
  BTC: [
    { sku: "ESP-01", name: "Double Espresso", unitPriceAtomic: 5_000n },
    { sku: "MAT-02", name: "Sapphire Matcha Latte", unitPriceAtomic: 7_000n },
    { sku: "CRS-03", name: "Butter Croissant", unitPriceAtomic: 5_500n },
    { sku: "CBW-04", name: "Nitro Cold Brew", unitPriceAtomic: 6_200n },
    { sku: "MUG-05", name: "Ceramic Pour-Over Mug", unitPriceAtomic: 27_500n },
    { sku: "BNS-06", name: "Single-Origin Beans (340g)", unitPriceAtomic: 21_000n },
  ],
  MSC: [
    { sku: "ESP-01", name: "Double Espresso", unitPriceAtomic: 150_000_000n },
    { sku: "MAT-02", name: "Sapphire Matcha Latte", unitPriceAtomic: 210_000_000n },
    { sku: "CRS-03", name: "Butter Croissant", unitPriceAtomic: 160_000_000n },
    { sku: "CBW-04", name: "Nitro Cold Brew", unitPriceAtomic: 185_000_000n },
    { sku: "MUG-05", name: "Ceramic Pour-Over Mug", unitPriceAtomic: 800_000_000n },
    { sku: "BNS-06", name: "Single-Origin Beans (340g)", unitPriceAtomic: 620_000_000n },
  ],
});

const state = {
  asset: "sUSDT",
  merchantName: "Sapphire Roasters",
  merchantAddress: "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
  keypadStr: "0",
  customCounter: 1,
  cart: [],
  taxBps: 825,
  tipMode: "bps", // "bps" | "fixed"
  tipBps: 1500,
  tipFixedStr: "",
  memo: "",
  splitWays: 1,
  orderSeq: 1001,
  orders: [],
  activeModal: null, // { invoiceId, invoice, splits, activeSplitIndex }
  lastExport: null, // { filename, mime, content, title }
};

const el = (id) => document.getElementById(id);

function createNode(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function formatCountdown(remainingMs) {
  const totalSec = Math.ceil(remainingMs / 1000);
  const mins = Math.floor(totalSec / 60);
  const secs = totalSec % 60;
  return `${mins}m ${String(secs).padStart(2, "0")}s left`;
}

function getDisclosures() {
  return {
    includeMerchant: el("disc-merchant").checked,
    includeAddress: el("disc-address").checked,
    includeItems: el("disc-items").checked,
    includeTaxTip: el("disc-taxtip").checked,
    includeMemo: el("disc-memo").checked,
    includeSplits: el("disc-splits").checked,
    includePaymentUri: el("disc-uri").checked,
  };
}

function validateMerchantAddressUi() {
  const statusEl = el("address-status");
  try {
    validateRecipientAddress(state.merchantAddress);
    statusEl.textContent = `Valid receiving address (${state.asset} settlement ready).`;
    statusEl.className = "status-line status-ok";
    return true;
  } catch (err) {
    statusEl.textContent = `Address rejected: ${err.message}`;
    statusEl.className = "status-line status-err";
    return false;
  }
}

function renderAssetSelector() {
  const host = el("asset-selector");
  const nodes = SUPPORTED_ASSET_CODES.map((code) => {
    const btn = createNode("button", code === state.asset ? "pill active" : "pill", code);
    btn.type = "button";
    btn.setAttribute("aria-pressed", String(code === state.asset));
    btn.addEventListener("click", () => {
      if (state.asset === code) return;
      state.asset = code;
      state.cart = [];
      state.keypadStr = "0";
      state.tipFixedStr = "";
      el("tip-fixed-input").value = "";
      renderAll();
    });
    return btn;
  });
  host.replaceChildren(...nodes);
  el("catalog-asset-badge").textContent = state.asset;
  el("keypad-asset").textContent = state.asset;
}

function renderCatalog() {
  const grid = el("sku-grid");
  const items = CATALOG_BY_ASSET[state.asset] || [];
  const cards = items.map((skuItem) => {
    const card = createNode("button", "sku-card");
    card.type = "button";
    card.appendChild(createNode("span", "sku-code", skuItem.sku));
    card.appendChild(createNode("span", "sku-name", skuItem.name));
    card.appendChild(
      createNode("span", "sku-price", formatAtomicDisplay(skuItem.unitPriceAtomic, state.asset))
    );
    card.addEventListener("click", () => addToCart(skuItem));
    return card;
  });
  grid.replaceChildren(...cards);
}

function addToCart({ sku, name, unitPriceAtomic }) {
  const existing = state.cart.find(
    (item) => item.sku === sku && item.unitPriceAtomic === unitPriceAtomic
  );
  if (existing) {
    existing.quantity += 1;
  } else {
    state.cart.push({ sku, name, unitPriceAtomic, quantity: 1 });
  }
  renderCartAndTotals();
}

function handleKeypadInput(key) {
  el("keypad-error").textContent = "";
  if (key === "back") {
    state.keypadStr = state.keypadStr.length > 1 ? state.keypadStr.slice(0, -1) : "0";
  } else if (key === ".") {
    if (!state.keypadStr.includes(".")) {
      state.keypadStr += ".";
    }
  } else if (/^\d$/.test(key)) {
    if (state.keypadStr === "0") {
      state.keypadStr = key;
    } else {
      const parts = state.keypadStr.split(".");
      if (parts.length === 2 && parts[1].length >= ATOMIC_DECIMALS) {
        el("keypad-error").textContent = `Maximum ${ATOMIC_DECIMALS} decimal places allowed.`;
        return;
      }
      if (state.keypadStr.length >= 19) {
        el("keypad-error").textContent = "Amount length limit reached.";
        return;
      }
      state.keypadStr += key;
    }
  }
  el("keypad-display").textContent = state.keypadStr;
}

function computeCurrentInvoice() {
  if (state.cart.length === 0) return { invoice: null, error: null };

  let tipBps = 0;
  let tipFixedAtomic = 0n;
  if (state.tipMode === "bps") {
    tipBps = state.tipBps;
  } else if (state.tipFixedStr.trim() !== "") {
    try {
      tipFixedAtomic = parseDecimalToAtomic(state.tipFixedStr.trim(), ATOMIC_DECIMALS);
    } catch (err) {
      return { invoice: null, error: `Invalid fixed tip: ${err.message}` };
    }
  }

  try {
    const invoice = calculateInvoice({
      items: state.cart,
      asset: state.asset,
      taxBps: state.taxBps,
      tipBps,
      tipFixedAtomic,
    });
    return { invoice, error: null };
  } catch (err) {
    return { invoice: null, error: err.message };
  }
}

function renderCartAndTotals() {
  const list = el("cart-list");
  if (state.cart.length === 0) {
    list.replaceChildren(
      createNode("div", "cart-empty", "Cart is empty. Tap a SKU or enter a custom amount.")
    );
  } else {
    const rows = state.cart.map((item, idx) => {
      const row = createNode("div", "cart-row");
      const info = createNode("div");
      info.appendChild(createNode("div", "cart-item-title", item.name));
      info.appendChild(
        createNode(
          "div",
          "cart-item-sub",
          `${item.sku} · ${formatAtomicDisplay(item.unitPriceAtomic, state.asset)}`
        )
      );

      const qtyBox = createNode("div", "qty-box");
      const decBtn = createNode("button", "btn btn-ghost btn-sm", "-");
      decBtn.type = "button";
      decBtn.setAttribute("aria-label", `Decrease quantity for ${item.name}`);
      decBtn.addEventListener("click", () => {
        if (item.quantity > 1) item.quantity -= 1;
        else state.cart.splice(idx, 1);
        renderCartAndTotals();
      });
      const qtyVal = createNode("span", "qty-val", String(item.quantity));
      const incBtn = createNode("button", "btn btn-ghost btn-sm", "+");
      incBtn.type = "button";
      incBtn.setAttribute("aria-label", `Increase quantity for ${item.name}`);
      incBtn.addEventListener("click", () => {
        item.quantity += 1;
        renderCartAndTotals();
      });
      qtyBox.append(decBtn, qtyVal, incBtn);

      const lineTotal = item.unitPriceAtomic * BigInt(item.quantity);
      const priceNode = createNode("span", "mono", formatAtomicDisplay(lineTotal, state.asset));

      const rmBtn = createNode("button", "btn btn-ghost btn-sm", "×");
      rmBtn.type = "button";
      rmBtn.setAttribute("aria-label", `Remove ${item.name}`);
      rmBtn.addEventListener("click", () => {
        state.cart.splice(idx, 1);
        renderCartAndTotals();
      });

      row.append(info, qtyBox, priceNode, rmBtn);
      return row;
    });
    list.replaceChildren(...rows);
  }

  const taxPct = `${(state.taxBps / 100).toFixed(2)}%`;
  el("tax-pct-readout").textContent = taxPct;

  const { invoice, error } = computeCurrentInvoice();
  const addrOk = validateMerchantAddressUi();
  const checkoutErr = el("checkout-error");
  const checkoutBtn = el("open-checkout-btn");

  if (!invoice) {
    el("subtotal-val").textContent = `0.00 ${state.asset}`;
    el("tax-val").textContent = `0.00 ${state.asset}`;
    el("tip-val").textContent = `0.00 ${state.asset}`;
    el("total-val").textContent = `0.00 ${state.asset}`;
    el("total-atomic-val").textContent = "0";
    el("split-breakdown").replaceChildren(
      createNode("span", "muted", "Add items to preview exact split shares.")
    );
    checkoutErr.textContent = error || "";
    checkoutBtn.disabled = true;
    return;
  }

  el("subtotal-val").textContent = formatAtomicDisplay(invoice.subtotalAtomic, state.asset);
  el("tax-val").textContent = formatAtomicDisplay(invoice.taxAtomic, state.asset);
  el("tip-val").textContent = formatAtomicDisplay(invoice.tipAtomic, state.asset);
  el("total-val").textContent = formatAtomicDisplay(invoice.totalAtomic, state.asset);
  el("total-atomic-val").textContent = `${invoice.totalAtomic.toString()} atomic (${formatAtomicToDecimal(invoice.totalAtomic, ATOMIC_DECIMALS)} ${state.asset})`;

  try {
    const split = splitInvoice(invoice.totalAtomic, state.splitWays);
    const chips = split.shares.slice(0, 12).map((share, idx) =>
      createNode(
        "span",
        "split-chip",
        `#${idx + 1}: ${formatAtomicToDecimal(share, ATOMIC_DECIMALS, { trimTrailingZeros: true, minDecimals: 2 })} ${state.asset}`
      )
    );
    if (split.shares.length > 12) {
      chips.push(createNode("span", "split-chip", `+${split.shares.length - 12} more shares`));
    }
    el("split-breakdown").replaceChildren(...chips);
    el("split-conservation-badge").textContent =
      split.ways === 1
        ? "Single Payment"
        : `Conserved: sum(${split.ways}) === ${split.totalAtomic.toString()}`;
    checkoutErr.textContent = "";
    checkoutBtn.disabled = !addrOk;
  } catch (err) {
    checkoutErr.textContent = err.message;
    checkoutBtn.disabled = true;
  }
}

function renderQrSvgIntoHost(hostEl, uri) {
  const qr = encodeQrMatrix(uri);
  const modulePx = 5;
  const q = qr.quietZone;
  const dim = (qr.size + 2 * q) * modulePx;

  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", `0 0 ${dim} ${dim}`);
  svg.setAttribute("width", String(dim));
  svg.setAttribute("height", String(dim));
  svg.setAttribute("shape-rendering", "crispEdges");
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", "Mastercoin payment QR code");

  const bg = document.createElementNS(SVG_NS, "rect");
  bg.setAttribute("width", "100%");
  bg.setAttribute("height", "100%");
  bg.setAttribute("fill", "#ffffff");
  svg.appendChild(bg);

  for (let y = 0; y < qr.size; y++) {
    for (let x = 0; x < qr.size; x++) {
      if (qr.modules[y][x]) {
        const r = document.createElementNS(SVG_NS, "rect");
        r.setAttribute("x", String((x + q) * modulePx));
        r.setAttribute("y", String((y + q) * modulePx));
        r.setAttribute("width", String(modulePx));
        r.setAttribute("height", String(modulePx));
        r.setAttribute("fill", "#0b1018");
        svg.appendChild(r);
      }
    }
  }

  hostEl.replaceChildren(svg);
  return qr;
}

function openCheckoutModal() {
  const { invoice, error } = computeCurrentInvoice();
  if (!invoice || error) {
    el("checkout-error").textContent = error || "Cart is empty.";
    return;
  }
  if (!validateMerchantAddressUi()) return;

  const splits = splitInvoice(invoice.totalAtomic, state.splitWays);
  const invoiceId = `POS-${state.orderSeq}`;
  state.activeModal = {
    invoiceId,
    invoice,
    splits,
    activeSplitIndex: 0,
  };

  renderModalContent();
  el("checkout-modal").classList.remove("hidden");
}

function closeCheckoutModal() {
  state.activeModal = null;
  el("checkout-modal").classList.add("hidden");
  el("modal-feedback").textContent = "";
}

function renderModalContent() {
  const modal = state.activeModal;
  if (!modal) return;

  const { invoiceId, invoice, splits, activeSplitIndex } = modal;
  const shareAtomic = splits.shares[activeSplitIndex];
  const splitLabel = splits.ways > 1 ? `${activeSplitIndex + 1}/${splits.ways}` : "";

  const tabsHost = el("modal-split-tabs");
  if (splits.ways > 1) {
    tabsHost.classList.remove("hidden");
    const tabs = splits.shares.map((_, idx) => {
      const btn = createNode(
        "button",
        idx === activeSplitIndex ? "pill active" : "pill",
        `Guest ${idx + 1}/${splits.ways}`
      );
      btn.type = "button";
      btn.setAttribute("role", "tab");
      btn.setAttribute("aria-selected", String(idx === activeSplitIndex));
      btn.addEventListener("click", () => {
        modal.activeSplitIndex = idx;
        renderModalContent();
      });
      return btn;
    });
    tabsHost.replaceChildren(...tabs);
  } else {
    tabsHost.classList.add("hidden");
    tabsHost.replaceChildren();
  }

  el("modal-title").textContent =
    splits.ways > 1
      ? `Invoice ${invoiceId} · Share ${splitLabel}`
      : `Invoice ${invoiceId}`;

  el("modal-amount-decimal").textContent = formatAtomicDisplay(shareAtomic, invoice.asset);
  el("modal-amount-atomic").textContent = `${shareAtomic.toString()} atomic`;

  const uri = buildPaymentUri({
    address: state.merchantAddress,
    amountAtomic: shareAtomic,
    asset: invoice.asset,
    invoiceId,
    memo: state.memo.trim(),
    merchant: state.merchantName.trim(),
    splitLabel,
  });

  // Strict round-trip validation before rendering QR.
  const parsed = parsePaymentUri(uri);
  el("modal-uri-text").value = parsed.canonicalUri;
  el("modal-uri-status").textContent = `Canonical URI Verified (${parsed.asset})`;

  const qr = renderQrSvgIntoHost(el("modal-qr-host"), parsed.canonicalUri);
  el("modal-qr-meta").textContent = `ISO/IEC 18004 QR V${qr.version}-M (${qr.size}×${qr.size}, mask ${qr.mask})`;
  el("modal-feedback").textContent = "";
}

function recordCurrentOrder() {
  const modal = state.activeModal;
  if (!modal) return;

  const fullUri = buildPaymentUri({
    address: state.merchantAddress,
    amountAtomic: modal.invoice.totalAtomic,
    asset: modal.invoice.asset,
    invoiceId: modal.invoiceId,
    memo: state.memo.trim(),
    merchant: state.merchantName.trim(),
  });

  const order = createOrderRecord({
    invoiceId: modal.invoiceId,
    invoice: modal.invoice,
    merchantName: state.merchantName.trim(),
    merchantAddress: state.merchantAddress,
    paymentUri: fullUri,
    splits: modal.splits,
    memo: state.memo.trim(),
    createdAtMs: Date.now(),
  });

  state.orders.unshift(order);
  state.orderSeq += 1;
  state.cart = [];
  state.memo = "";
  el("invoice-memo").value = "";
  closeCheckoutModal();
  renderCartAndTotals();
  renderOrders();
  showReceiptExport(order);
}

function showExportPreview({ title, filename, mime, content }) {
  state.lastExport = { title, filename, mime, content };
  el("export-preview-title").textContent = title;
  el("export-preview-out").textContent = content;
  el("export-preview-wrap").classList.remove("hidden");
  el("download-export-btn").classList.remove("hidden");
}

function showReceiptExport(order) {
  const { json } = exportSelectiveReceipt(order, getDisclosures());
  showExportPreview({
    title: `Selective-Disclosure Receipt (${order.invoiceId})`,
    filename: `${order.invoiceId.toLowerCase()}-receipt.json`,
    mime: "application/json",
    content: json,
  });
}

function showRecordTransferExport(order) {
  const bundle = buildPosRecordTransferBundle(order);
  const check = verifyPosRecordTransferBundle(bundle);
  if (!check.ok) {
    el("checkout-error").textContent = `DCAN transfer bundle verification failed: ${check.error}`;
    return;
  }
  el("checkout-error").textContent = "";
  showExportPreview({
    title: `Record Transfer Bundle (DCAN v1 · ${order.invoiceId})`,
    filename: `${order.invoiceId.toLowerCase()}-dcan-transfer.json`,
    mime: "application/json",
    content: bundle.json,
  });
}

function renderOrders() {
  const host = el("orders-list");
  if (state.orders.length === 0) {
    host.replaceChildren(
      createNode("div", "cart-empty", "No recorded orders yet. Complete a QR checkout to issue a receipt.")
    );
    return;
  }

  const now = Date.now();
  const cards = state.orders.map((order, idx) => {
    const card = createNode("article", "order-card");
    const win = getUndoWindowStatus(order, now);

    const left = createNode("div");
    const titleRow = createNode("div", "order-meta");
    titleRow.appendChild(createNode("strong", "mono", order.invoiceId));
    titleRow.appendChild(
      createNode(
        "span",
        order.status === "voided" ? "badge badge-danger" : "badge badge-ok",
        order.status.toUpperCase()
      )
    );
    if (order.splits.ways > 1) {
      titleRow.appendChild(createNode("span", "badge badge-accent", `${order.splits.ways}-way split`));
    }
    left.appendChild(titleRow);
    left.appendChild(
      createNode(
        "p",
        "muted",
        `${new Date(order.createdAtMs).toLocaleTimeString()} · ${order.invoice.items.length} line(s)${order.memo ? ` · ${order.memo}` : ""}`
      )
    );

    const mid = createNode("div");
    mid.appendChild(
      createNode("div", "mono", formatAtomicDisplay(order.invoice.totalAtomic, order.invoice.asset))
    );
    const windowText =
      win.status === "voided"
        ? `Voided: ${order.voidReason}`
        : win.canVoid
          ? `Undo window: ${formatCountdown(win.remainingMs)}`
          : "45m undo window expired";
    mid.appendChild(createNode("div", "muted", windowText));

    const actions = createNode("div", "order-actions");
    const receiptBtn = createNode("button", "btn btn-secondary btn-sm", "Receipt JSON");
    receiptBtn.type = "button";
    receiptBtn.addEventListener("click", () => showReceiptExport(order));

    const transferBtn = createNode("button", "btn btn-secondary btn-sm", "Record Transfer (DCAN)");
    transferBtn.type = "button";
    transferBtn.disabled = order.status !== "paid";
    transferBtn.addEventListener("click", () => {
      try {
        showRecordTransferExport(order);
      } catch (err) {
        el("checkout-error").textContent = err.message;
      }
    });

    const voidBtn = createNode("button", "btn btn-danger btn-sm", "Void Order");
    voidBtn.type = "button";
    voidBtn.disabled = !win.canVoid;
    voidBtn.addEventListener("click", () => {
      try {
        state.orders[idx] = voidOrder(order, {
          reason: "Merchant POS void within 45m window",
          nowMs: Date.now(),
        });
        renderOrders();
        showReceiptExport(state.orders[idx]);
      } catch (err) {
        el("checkout-error").textContent = err.message;
      }
    });

    actions.append(receiptBtn, transferBtn, voidBtn);
    card.append(left, mid, actions);
    return card;
  });

  host.replaceChildren(...cards);
}

function wireEvents() {
  el("merchant-name").addEventListener("input", (e) => {
    state.merchantName = e.target.value;
  });

  el("merchant-address").addEventListener("input", (e) => {
    state.merchantAddress = e.target.value.trim();
    renderCartAndTotals();
  });

  el("keypad-grid").addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-key]");
    if (!btn) return;
    handleKeypadInput(btn.getAttribute("data-key"));
  });

  el("keypad-clear").addEventListener("click", () => {
    state.keypadStr = "0";
    el("keypad-display").textContent = "0";
    el("keypad-error").textContent = "";
  });

  el("keypad-add").addEventListener("click", () => {
    el("keypad-error").textContent = "";
    try {
      const atomic = parseDecimalToAtomic(state.keypadStr, ATOMIC_DECIMALS);
      if (atomic <= 0n) {
        el("keypad-error").textContent = "Enter an amount greater than 0.";
        return;
      }
      const label = el("custom-label").value.trim() || `Custom Item #${state.customCounter}`;
      const sku = `CUSTOM-${state.customCounter++}`;
      addToCart({ sku, name: label, unitPriceAtomic: atomic });
      state.keypadStr = "0";
      el("keypad-display").textContent = "0";
      el("custom-label").value = "";
    } catch (err) {
      el("keypad-error").textContent = err.message;
    }
  });

  el("clear-cart-btn").addEventListener("click", () => {
    state.cart = [];
    renderCartAndTotals();
  });

  el("tax-presets").addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-tax-bps]");
    if (!btn) return;
    state.taxBps = Number(btn.getAttribute("data-tax-bps"));
    el("tax-bps-input").value = String(state.taxBps);
    for (const p of el("tax-presets").querySelectorAll(".pill")) {
      p.classList.toggle("active", p === btn);
    }
    renderCartAndTotals();
  });

  el("tax-bps-input").addEventListener("input", (e) => {
    const v = Number(e.target.value);
    if (Number.isInteger(v) && v >= 0 && v <= 10000) {
      state.taxBps = v;
      for (const p of el("tax-presets").querySelectorAll(".pill")) {
        p.classList.toggle("active", Number(p.getAttribute("data-tax-bps")) === v);
      }
      renderCartAndTotals();
    }
  });

  el("tip-mode-bps").addEventListener("click", () => {
    state.tipMode = "bps";
    el("tip-mode-bps").classList.add("active");
    el("tip-mode-fixed").classList.remove("active");
    el("tip-bps-panel").classList.remove("hidden");
    el("tip-fixed-panel").classList.add("hidden");
    renderCartAndTotals();
  });

  el("tip-mode-fixed").addEventListener("click", () => {
    state.tipMode = "fixed";
    el("tip-mode-fixed").classList.add("active");
    el("tip-mode-bps").classList.remove("active");
    el("tip-fixed-panel").classList.remove("hidden");
    el("tip-bps-panel").classList.add("hidden");
    renderCartAndTotals();
  });

  el("tip-presets").addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-tip-bps]");
    if (!btn) return;
    state.tipBps = Number(btn.getAttribute("data-tip-bps"));
    for (const p of el("tip-presets").querySelectorAll(".pill")) {
      p.classList.toggle("active", p === btn);
    }
    renderCartAndTotals();
  });

  el("tip-fixed-input").addEventListener("input", (e) => {
    state.tipFixedStr = e.target.value;
    renderCartAndTotals();
  });

  el("invoice-memo").addEventListener("input", (e) => {
    state.memo = e.target.value;
  });

  el("split-presets").addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-split]");
    if (!btn) return;
    state.splitWays = Number(btn.getAttribute("data-split"));
    el("split-ways-input").value = String(state.splitWays);
    for (const p of el("split-presets").querySelectorAll(".pill")) {
      p.classList.toggle("active", p === btn);
    }
    renderCartAndTotals();
  });

  el("split-ways-input").addEventListener("input", (e) => {
    const v = Number(e.target.value);
    if (Number.isInteger(v) && v >= 1 && v <= 100) {
      state.splitWays = v;
      for (const p of el("split-presets").querySelectorAll(".pill")) {
        p.classList.toggle("active", Number(p.getAttribute("data-split")) === v);
      }
      renderCartAndTotals();
    }
  });

  el("open-checkout-btn").addEventListener("click", openCheckoutModal);
  el("modal-close-btn").addEventListener("click", closeCheckoutModal);
  el("modal-record-btn").addEventListener("click", recordCurrentOrder);

  el("modal-copy-uri-btn").addEventListener("click", async () => {
    const text = el("modal-uri-text").value;
    try {
      await navigator.clipboard.writeText(text);
      el("modal-feedback").textContent = "Canonical payment URI copied to clipboard.";
    } catch {
      el("modal-feedback").textContent = "Clipboard unavailable — select and copy from the URI box.";
    }
  });

  el("export-csv-btn").addEventListener("click", () => {
    const csv = exportLedgerCsv(state.orders);
    showExportPreview({
      title: `Formula-Safe CSV Ledger (${state.orders.length} order(s))`,
      filename: "mastercoin-pos-ledger.csv",
      mime: "text/csv;charset=utf-8",
      content: csv,
    });
  });

  el("copy-export-btn").addEventListener("click", async () => {
    if (!state.lastExport) return;
    try {
      await navigator.clipboard.writeText(state.lastExport.content);
      el("export-preview-title").textContent = `${state.lastExport.title} · Copied`;
    } catch {
      el("export-preview-title").textContent = `${state.lastExport.title} · Copy manually`;
    }
  });

  el("download-export-btn").addEventListener("click", () => {
    if (!state.lastExport) return;
    const blob = new Blob([state.lastExport.content], { type: state.lastExport.mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = state.lastExport.filename;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });

  // Live 45-minute undo countdown refresh every second when orders exist.
  setInterval(() => {
    if (state.orders.length > 0) renderOrders();
  }, 1000);
}

function renderAll() {
  renderAssetSelector();
  renderCatalog();
  renderCartAndTotals();
  renderOrders();
}

wireEvents();
renderAll();
