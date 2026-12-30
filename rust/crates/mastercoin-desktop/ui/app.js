(function () {
  "use strict";

  const $ = (id) => document.getElementById(id);

  let currentMode = "shielded_pq";
  let cachedContacts = [];
  let lastEstimate = null;

  function pretty(data) {
    if (typeof data === "string") return data;
    try {
      return JSON.stringify(data, null, 2);
    } catch (_) {
      return String(data);
    }
  }

  async function api(method, path, body) {
    const opts = { method, headers: {}, credentials: "same-origin" };
    if (body !== undefined) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = typeof body === "string" ? body : JSON.stringify(body);
    }
    try {
      const resp = await fetch(path, opts);
      const text = await resp.text();
      try {
        return { ok: resp.ok, status: resp.status, data: JSON.parse(text) };
      } catch (_) {
        return { ok: resp.ok, status: resp.status, data: text };
      }
    } catch (err) {
      return { ok: false, status: 0, data: { ok: false, error: "Network error: " + String(err) } };
    }
  }

  function switchView(target) {
    document.querySelectorAll(".nav-btn").forEach((b) => {
      b.classList.toggle("active", b.getAttribute("data-view") === target);
    });
    document.querySelectorAll(".view").forEach((v) => {
      v.classList.toggle("active", v.id === "view-" + target);
    });
  }

  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.getAttribute("data-view")));
  });
  $("btn-jump-send").addEventListener("click", () => switchView("send"));
  $("btn-jump-contacts").addEventListener("click", () => switchView("contacts"));

  // Consumer mode: Simple (default) hides advanced protocol tools; persisted.
  const ADVANCED_VIEWS = ["quantum-wizard", "l1", "shielded", "commerce"];
  function uiMode() {
    try {
      return window.localStorage.getItem("mastercoin-desktop-mode") === "advanced" ? "advanced" : "simple";
    } catch (_) {
      return "simple";
    }
  }
  function applyMode(mode) {
    try {
      window.localStorage.setItem("mastercoin-desktop-mode", mode);
    } catch (_) {}
    document.querySelectorAll(".nav-advanced").forEach((el) => {
      el.style.display = mode === "advanced" ? "" : "none";
    });
    const toggle = $("btn-mode-toggle");
    if (toggle) toggle.textContent = mode === "advanced" ? "Mode: Advanced" : "Mode: Simple";
    if (mode === "simple") {
      const active = document.querySelector(".nav-btn.active");
      if (active && ADVANCED_VIEWS.indexOf(active.getAttribute("data-view")) !== -1) {
        switchView("overview");
      }
    }
  }
  if ($("btn-mode-toggle")) {
    $("btn-mode-toggle").addEventListener("click", () => {
      applyMode(uiMode() === "advanced" ? "simple" : "advanced");
    });
  }
  applyMode(uiMode());

  // Portfolio hero (Home): human-decimal balances via formatAtomicHuman.
  function heroSet(id, value) {
    const el = $(id);
    if (el) el.textContent = value;
  }
  function atomicField(obj, keys) {
    if (!obj || typeof obj !== "object") return null;
    for (const k of keys) {
      const v = obj[k];
      if (typeof v === "number" && Number.isFinite(v)) return v;
      if (typeof v === "string" && /^[0-9]+$/.test(v.trim())) return v.trim();
    }
    return null;
  }
  function assetBalance(data, symbols) {
    if (!data || typeof data !== "object") return null;
    const lists = [data.balances, data.assets, data.accounts];
    for (const list of lists) {
      if (Array.isArray(list)) {
        for (const entry of list) {
          if (!entry || typeof entry !== "object") continue;
          const sym = String(entry.symbol || entry.asset || entry.name || "").toUpperCase();
          if (symbols.indexOf(sym) !== -1) {
            const v = atomicField(entry, ["balance_atomic", "balance", "amount_atomic", "amount", "total"]);
            if (v !== null) return v;
          }
        }
      } else if (list && typeof list === "object") {
        for (const sym of symbols) {
          if (list[sym] !== undefined) {
            const v = atomicField(list[sym], ["balance_atomic", "balance", "amount_atomic", "amount", "total"]);
            if (v !== null) return v;
            if (typeof list[sym] === "number" || typeof list[sym] === "string") return list[sym];
          }
        }
      }
    }
    return null;
  }
  async function refreshPortfolio() {
    const res = await api("GET", "/api/v1/shielded/balance");
    if (!res.ok || !res.data || typeof res.data !== "object") {
      heroSet("hero-bal-msc", "\u2014");
      heroSet("hero-bal-btc", "\u2014");
      heroSet("hero-bal-usdt", "\u2014");
      return;
    }
    const d = res.data;
    let msc = assetBalance(d, ["MSC", "MASTERCOIN"]);
    if (msc === null) msc = atomicField(d, ["balance_atomic", "balance", "total_atomic", "total", "available_atomic", "available"]);
    const btc = assetBalance(d, ["BTC", "SBTC", "WBTC"]);
    const usdt = assetBalance(d, ["USDT", "USD\u20ae", "TETHER"]);
    heroSet("hero-bal-msc", msc === null ? "\u2014" : formatAtomicHuman(msc));
    heroSet("hero-bal-btc", btc === null ? "\u2014" : formatAtomicHuman(btc));
    heroSet("hero-bal-usdt", usdt === null ? "\u2014" : formatAtomicHuman(usdt));
  }

  // ---- Toasts (job 1845 item 4): human-friendly feedback, textContent only.
  function showToast(message) {
    const root = $("toast-root");
    if (!root) return;
    const el = document.createElement("div");
    el.className = "toast";
    el.textContent = message;
    root.appendChild(el);
    window.setTimeout(() => { if (el.parentNode) el.parentNode.removeChild(el); }, 3400);
  }


  // ---- Technical-details cards (job 1845 item 4 remainder): the output
  // element shows a short human summary; the raw JSON moves into a
  // collapsible <details> card inserted right after it. DOM APIs only
  // (createElement / textContent) - no markup-string injection anywhere.
  function showTechnical(outId, summary, data) {
    const el = $(outId);
    if (!el) return;
    el.textContent = summary;
    const prev = document.querySelector('details.tech-details[data-for="' + outId + '"]');
    if (prev && prev.parentNode) prev.parentNode.removeChild(prev);
    const details = document.createElement("details");
    details.className = "tech-details";
    details.setAttribute("data-for", outId);
    const sum = document.createElement("summary");
    sum.textContent = "Technical details";
    const pre = document.createElement("pre");
    pre.className = "out tech-out";
    pre.textContent = pretty(data);
    details.appendChild(sum);
    details.appendChild(pre);
    if (el.parentNode) el.parentNode.insertBefore(details, el.nextSibling);
  }

  // ---- Zero-dependency QR encoder (job 1845 item 2): byte mode, ECC M,
  // versions 1-10, mask 0. Verified byte-for-byte against a reference encoder
  // and by decoding rendered matrices with an independent QR decoder.
// ---- Zero-dependency ISO/IEC 18004 QR encoder (Versions 1..40, ECC L & M,
// Alphanumeric + Byte modes) supporting full 2,050-char Hybrid-PQ msc1/tmsc1
// addresses + optional Animated Multi-Frame QR mode for fast phone scanning.
const QR_ALNUM = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";
const QR_ECC_L = [
  null,
  [7,1],[10,1],[15,1],[20,1],[26,1],[18,2],[20,2],[24,2],[30,2],[18,4],
  [20,4],[24,4],[26,4],[30,4],[22,6],[24,6],[28,6],[30,6],[28,7],[28,8],
  [28,8],[28,9],[30,9],[30,10],[26,12],[28,12],[30,12],[30,13],[30,14],[30,15],
  [30,16],[30,17],[30,18],[30,19],[30,19],[30,20],[30,21],[30,22],[30,24],[30,25],
];
const QR_ECC_M = [
  null,
  [10,1],[16,1],[26,1],[18,2],[24,2],[16,4],[18,4],[22,4],[22,5],[26,5],
  [30,5],[22,8],[22,9],[24,9],[24,10],[28,10],[28,11],[26,13],[26,14],[26,16],
  [26,17],[28,17],[28,18],[28,20],[28,21],[28,23],[28,25],[28,26],[28,28],[28,29],
  [28,31],[28,33],[28,35],[28,37],[28,38],[28,40],[28,43],[28,45],[28,47],[28,49],
];

// GF(256) with primitive polynomial 0x11d, generator 2.
const GF_EXP = new Array(512), GF_LOG = new Array(256);
(function () {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x; GF_LOG[x] = i;
    x <<= 1; if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
})();
function gfMul(a, b) { return a === 0 || b === 0 ? 0 : GF_EXP[GF_LOG[a] + GF_LOG[b]]; }

function rsGenerator(deg) {
  let poly = [1];
  for (let i = 0; i < deg; i++) {
    const nxt = new Array(poly.length + 1).fill(0);
    for (let j = 0; j < poly.length; j++) {
      nxt[j] ^= poly[j];
      nxt[j + 1] ^= gfMul(poly[j], GF_EXP[i]);
    }
    poly = nxt;
  }
  return poly.slice(1);
}
function rsRemainder(data, gen) {
  const res = new Array(gen.length).fill(0);
  for (const b of data) {
    const factor = b ^ res.shift();
    res.push(0);
    for (let i = 0; i < gen.length; i++) res[i] ^= gfMul(gen[i], factor);
  }
  return res;
}

function qrRawCapacity(ver) {
  const e = Math.floor(ver / 7) + 2;
  const size = ver * 4 + 17;
  let modules = size * size - 3 * 64 - 2 * (size - 16) - 31;
  if (ver >= 2) modules -= (e * e - 3) * 25 - (e - 2) * 10;
  if (ver >= 7) modules -= 36;
  return [Math.floor(modules / 8), modules % 8];
}

function qrAlignPositions(ver) {
  if (ver === 1) return [];
  const numAlign = Math.floor(ver / 7) + 2;
  const step = ver === 32 ? 26 : Math.floor((ver * 4 + numAlign * 2 + 1) / (numAlign * 2 - 2)) * 2;
  const tail = [];
  let pos = ver * 4 + 10;
  for (let i = 0; i < numAlign - 1; i++) { tail.push(pos); pos -= step; }
  return [6].concat(tail.reverse());
}

function normalizeQrPayload(text) {
  const t = String(text || "").trim();
  const low = t.toLowerCase();
  const prefixes = ["msc1","tmsc1","rmsc1","bc1","tb1","bcrt1","qs1","qst1","qsb1","qsbt1","mscqr:"];
  for (const p of prefixes) {
    if (low.startsWith(p)) return t.toUpperCase();
  }
  return t;
}

function isQrAlnum(s) {
  for (let i = 0; i < s.length; i++) {
    if (QR_ALNUM.indexOf(s[i]) === -1) return false;
  }
  return true;
}

function qrDataCodewords(payload, version, totalDataCw, useAlnum) {
  const bits = [];
  const push = (val, len) => { for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1); };
  if (useAlnum) {
    const countBits = version <= 9 ? 9 : (version <= 26 ? 11 : 13);
    push(0x2, 4);
    push(payload.length, countBits);
    let i = 0;
    while (i + 1 < payload.length) {
      push(QR_ALNUM.indexOf(payload[i]) * 45 + QR_ALNUM.indexOf(payload[i + 1]), 11);
      i += 2;
    }
    if (i < payload.length) push(QR_ALNUM.indexOf(payload[i]), 6);
  } else {
    const bytes = [];
    for (let i = 0; i < payload.length; i++) {
      const c = payload.charCodeAt(i);
      if (c > 0xff) return null;
      bytes.push(c);
    }
    const countBits = version <= 9 ? 8 : 16;
    push(0x4, 4);
    push(bytes.length, countBits);
    for (const b of bytes) push(b, 8);
  }
  const capBits = totalDataCw * 8;
  if (bits.length > capBits) return null;
  push(0, Math.min(4, capBits - bits.length));
  while (bits.length % 8 !== 0) bits.push(0);
  const pads = [0xec, 0x11];
  for (let p = 0; bits.length < capBits; p++) push(pads[p % 2], 8);
  const out = [];
  for (let i = 0; i < bits.length; i += 8) {
    let v = 0; for (let j = 0; j < 8; j++) v = (v << 1) | bits[i + j];
    out.push(v);
  }
  return out;
}

function qrMatrixInfo(rawText) {
  const payload = normalizeQrPayload(rawText);
  if (!payload) return null;
  const useAlnum = isQrAlnum(payload);
  let version = 0, useLevelM = true, dataCw = null;
  for (let v = 1; v <= 40; v++) {
    const [totalCw] = qrRawCapacity(v);
    const [ecPerBlock, numBlocks] = v <= 14 ? QR_ECC_M[v] : QR_ECC_L[v];
    const dlen = totalCw - ecPerBlock * numBlocks;
    const enc = qrDataCodewords(payload, v, dlen, useAlnum);
    if (enc !== null) { version = v; useLevelM = v <= 14; dataCw = enc; break; }
  }
  if (version === 0 || !dataCw) return null;

  const [totalCw, remBits] = qrRawCapacity(version);
  const [ecPerBlock, numBlocks] = useLevelM ? QR_ECC_M[version] : QR_ECC_L[version];
  const totalDataCw = totalCw - ecPerBlock * numBlocks;
  const shortLen = Math.floor(totalDataCw / numBlocks);
  const numLong = totalDataCw % numBlocks;
  const numShort = numBlocks - numLong;
  const gen = rsGenerator(ecPerBlock);
  const dataBlocks = [], eccBlocks = [];
  let off = 0;
  for (let b = 0; b < numBlocks; b++) {
    const len = b < numShort ? shortLen : shortLen + 1;
    const d = dataCw.slice(off, off + len); off += len;
    dataBlocks.push(d);
    eccBlocks.push(rsRemainder(d, gen));
  }
  const interleaved = [];
  const maxD = shortLen + (numLong > 0 ? 1 : 0);
  for (let i = 0; i < maxD; i++)
    for (const d of dataBlocks) if (i < d.length) interleaved.push(d[i]);
  for (let i = 0; i < ecPerBlock; i++)
    for (const e of eccBlocks) interleaved.push(e[i]);
  const bits = [];
  for (const byte of interleaved) for (let i = 7; i >= 0; i--) bits.push((byte >>> i) & 1);
  for (let i = 0; i < remBits; i++) bits.push(0);

  const size = version * 4 + 17;
  const m = Array.from({ length: size }, () => new Array(size).fill(0));
  const fn = Array.from({ length: size }, () => new Array(size).fill(false));
  const setFn = (x, y, val) => { if (0 <= x && x < size && 0 <= y && y < size) { m[y][x] = val; fn[y][x] = true; } };
  for (let i = 0; i < size; i++) { setFn(i, 6, i % 2 === 0 ? 1 : 0); setFn(6, i, i % 2 === 0 ? 1 : 0); }
  const finder = (cx, cy) => {
    for (let dy = -4; dy <= 4; dy++) for (let dx = -4; dx <= 4; dx++) {
      const d = Math.max(Math.abs(dx), Math.abs(dy));
      setFn(cx + dx, cy + dy, d !== 2 && d !== 4 ? 1 : 0);
    }
  };
  finder(3, 3); finder(size - 4, 3); finder(3, size - 4);
  const align = qrAlignPositions(version);
  for (const a of align) for (const b of align) {
    if ((a === 6 && b === 6) || (a === 6 && b === size - 7) || (a === size - 7 && b === 6)) continue;
    for (let dy = -2; dy <= 2; dy++) for (let dx = -2; dx <= 2; dx++) {
      const d = Math.max(Math.abs(dx), Math.abs(dy));
      setFn(a + dx, b + dy, d !== 1 ? 1 : 0);
    }
  }
  for (let i = 0; i < 6; i++) setFn(8, i, 0);
  setFn(8, 7, 0); setFn(8, 8, 0); setFn(7, 8, 0);
  for (let i = 9; i < 15; i++) setFn(14 - i, 8, 0);
  for (let i = 0; i < 8; i++) setFn(size - 1 - i, 8, 0);
  for (let i = 8; i < 15; i++) setFn(8, size - 15 + i, 0);
  setFn(8, size - 8, 1);
  if (version >= 7) {
    let rem = version;
    for (let i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >> 11) * 0x1f25);
    const vb = (version << 12) | rem;
    for (let i = 0; i < 18; i++) {
      const bit = (vb >>> i) & 1;
      setFn(Math.floor(i / 3), size - 11 + (i % 3), bit);
      setFn(size - 11 + (i % 3), Math.floor(i / 3), bit);
    }
  }
  let idx = 0, dir = -1;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let vert = 0; vert < size; vert++) {
      for (let j = 0; j < 2; j++) {
        const x = right - j;
        const y = dir < 0 ? size - 1 - vert : vert;
        if (fn[y][x]) continue;
        let bit = idx < bits.length ? bits[idx++] : 0;
        if ((x + y) % 2 === 0) bit ^= 1;
        m[y][x] = bit;
      }
    }
    dir = -dir;
  }
  const fmtData = (useLevelM ? 0 : 1) << 3;
  let rem = fmtData;
  for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >> 9) * 0x537);
  const fb = ((fmtData << 10) | rem) ^ 0x5412;
  const get = (i) => (fb >>> i) & 1;
  for (let i = 0; i <= 5; i++) m[i][8] = get(i);
  m[7][8] = get(6); m[8][8] = get(7); m[8][7] = get(8);
  for (let i = 9; i < 15; i++) m[8][14 - i] = get(i);
  for (let i = 0; i < 8; i++) m[8][size - 1 - i] = get(i);
  for (let i = 8; i < 15; i++) m[size - 15 + i][8] = get(i);
  m[size - 8][8] = 1;
  return { matrix: m, version, ecc: useLevelM ? "M" : "L", mode: useAlnum ? "Alphanumeric" : "Byte" };
}

function qrMatrix(text) {
  const info = qrMatrixInfo(text);
  return info ? info.matrix : null;
}

function renderQrSvg(container, text, pxSize) {
  while (container.firstChild) container.removeChild(container.firstChild);
  const info = qrMatrixInfo(text);
  const NS = "http://www.w3.org/2000/svg";
  if (!info) {
    const p = document.createElement("p");
    p.className = "muted";
    p.textContent = "Payload exceeds QR V40 capacity; copy it instead.";
    container.appendChild(p);
    return null;
  }
  const matrix = info.matrix;
  const size = matrix.length, quiet = 4, dim = size + quiet * 2;
  const svg = document.createElementNS(NS, "svg");
  svg.setAttribute("viewBox", "0 0 " + dim + " " + dim);
  svg.setAttribute("width", String(pxSize || 240));
  svg.setAttribute("height", String(pxSize || 240));
  svg.setAttribute("shape-rendering", "crispEdges");
  svg.setAttribute("role", "img");
  svg.style.borderRadius = "10px";
  const bg = document.createElementNS(NS, "rect");
  bg.setAttribute("x", "0"); bg.setAttribute("y", "0");
  bg.setAttribute("width", String(dim)); bg.setAttribute("height", String(dim));
  bg.setAttribute("fill", "#ffffff");
  svg.appendChild(bg);
  // Single compact SVG path for fast V1..V40 rendering
  const parts = [];
  for (let y = 0; y < size; y++) {
    const row = matrix[y];
    for (let x = 0; x < size; x++) {
      if (row[x]) parts.push("M" + (x + quiet) + "," + (y + quiet) + "h1v1h-1z");
    }
  }
  const path = document.createElementNS(NS, "path");
  path.setAttribute("d", parts.join(""));
  path.setAttribute("fill", "#000000");
  svg.appendChild(path);
  container.appendChild(svg);
  return info;
}

let receiveQrAnimTimer = null;
let receiveQrAnimated = false;
function stopReceiveQrAnim() {
  if (receiveQrAnimTimer) { window.clearInterval(receiveQrAnimTimer); receiveQrAnimTimer = null; }
}
function buildAnimatedQrFrames(text, chunkSize) {
  const norm = normalizeQrPayload(text);
  const cs = chunkSize || 340;
  if (norm.length <= cs) return [norm];
  const total = Math.ceil(norm.length / cs);
  const out = [];
  for (let i = 0; i < total; i++) {
    out.push("MSCQR:" + (i + 1) + "/" + total + ":" + norm.slice(i * cs, (i + 1) * cs));
  }
  return out;
}
function renderReceiveQr(text) {
  stopReceiveQrAnim();
  const box = $("receive-qr");
  const modeRow = $("receive-qr-mode-row");
  const meta = $("receive-qr-meta");
  if (!box) return;
  const frames = buildAnimatedQrFrames(text, 340);
  const canAnim = frames.length > 1;
  if (modeRow) modeRow.style.display = canAnim ? "flex" : "none";
  if (receiveQrAnimated && canAnim) {
    let idx = 0;
    const drawFrame = () => {
      const info = renderQrSvg(box, frames[idx], 240);
      if (meta && info) meta.textContent = "Frame " + (idx + 1) + "/" + frames.length + " (V" + info.version + "-" + info.ecc + ")";
      idx = (idx + 1) % frames.length;
    };
    drawFrame();
    receiveQrAnimTimer = window.setInterval(drawFrame, 420);
  } else {
    const info = renderQrSvg(box, text, 240);
    if (meta && info) meta.textContent = "QR V" + info.version + "-" + info.ecc + " (" + info.mode + ")";
  }
}

  // ---- Receive modal (job 1845 item 2).
  let receiveAddress = "";
  async function openReceiveModal() {
    const modal = $("receive-modal");
    if (!modal) return;
    modal.style.display = "flex";
    $("receive-status").textContent = "Loading your address\u2026";
    const res = await api("GET", "/api/v1/shielded/address");
    const picked = pickUnifiedShieldedAddr(res.data);
    if (!picked) {
      $("receive-address").textContent = "";
      $("receive-status").textContent = "Connect mastercoin-shielded to show your receive address.";
      return;
    }
    receiveAddress = picked;
    lastMsc1Address = picked;
    $("receive-address").textContent = picked;
    $("receive-status").textContent = "";
    renderReceiveQr(picked);
  }
  function closeReceiveModal() {
    stopReceiveQrAnim();
    const modal = $("receive-modal");
    if (modal) modal.style.display = "none";
  }
  if ($("btn-qr-mode-static")) {
    $("btn-qr-mode-static").addEventListener("click", () => {
      receiveQrAnimated = false;
      if (receiveAddress) renderReceiveQr(receiveAddress);
    });
  }
  if ($("btn-qr-mode-anim")) {
    $("btn-qr-mode-anim").addEventListener("click", () => {
      receiveQrAnimated = true;
      if (receiveAddress) renderReceiveQr(receiveAddress);
    });
  }

  function renderWordGrid(container, phrase) {
    if (!container) return;
    container.textContent = "";
    const words = String(phrase || "").trim().split(/\s+/).filter(Boolean);
    words.forEach((w, idx) => {
      const chip = document.createElement("div");
      chip.className = "word-chip";
      const num = document.createElement("span");
      num.className = "word-num";
      num.textContent = String(idx + 1) + ".";
      const txt = document.createElement("span");
      txt.textContent = w;
      chip.appendChild(num);
      chip.appendChild(txt);
      container.appendChild(chip);
    });
  }

  const SECRET_CLIPBOARD_CLEAR_MS = 60000;
  let secretClipboardTimer = null;
  let lastCopiedSecret = "";
  let modalSeedCache = "";
  let freshRecoveryCode = "";
  let revealedRecoveryCode = "";

  async function clearSecretClipboardNow() {
    if (secretClipboardTimer !== null) {
      clearTimeout(secretClipboardTimer);
      secretClipboardTimer = null;
    }
    const expected = lastCopiedSecret;
    lastCopiedSecret = "";
    if (!expected || !navigator.clipboard) return;
    try {
      if (typeof navigator.clipboard.readText === "function") {
        const current = await navigator.clipboard.readText();
        if (current !== expected) return;
      }
      await navigator.clipboard.writeText("");
    } catch (_) {
      try { await navigator.clipboard.writeText(""); } catch (__) {}
    }
  }

  async function copySecretWithAutoClear(secret) {
    if (!secret || !navigator.clipboard) throw new Error("Clipboard unavailable");
    await navigator.clipboard.writeText(secret);
    lastCopiedSecret = secret;
    if (secretClipboardTimer !== null) clearTimeout(secretClipboardTimer);
    startClipboardCountdown(Math.round(SECRET_CLIPBOARD_CLEAR_MS / 1000));
    secretClipboardTimer = setTimeout(() => {
      void clearSecretClipboardNow();
    }, SECRET_CLIPBOARD_CLEAR_MS);
  }

  let clipboardCountdownInterval = null;
  function stopClipboardCountdown() {
    if (clipboardCountdownInterval !== null) {
      clearInterval(clipboardCountdownInterval);
      clipboardCountdownInterval = null;
    }
    const pill = $("clipboard-countdown-pill");
    if (pill) pill.style.display = "none";
  }
  function startClipboardCountdown(totalSeconds) {
    stopClipboardCountdown();
    const pill = $("clipboard-countdown-pill");
    const txt = $("clipboard-countdown-text");
    if (!pill || !txt) return;
    let remaining = totalSeconds;
    txt.textContent = "Clipboard clears in " + remaining + "s";
    pill.style.display = "inline-flex";
    clipboardCountdownInterval = setInterval(() => {
      remaining -= 1;
      if (remaining <= 0) {
        stopClipboardCountdown();
      } else {
        txt.textContent = "Clipboard clears in " + remaining + "s";
      }
    }, 1000);
  }
  if ($("btn-clear-clipboard-now")) {
    $("btn-clear-clipboard-now").addEventListener("click", () => {
      void clearSecretClipboardNow();
      stopClipboardCountdown();
      showToast("Sensitive clipboard cleared");
    });
  }

  function openBackupModal() {
    const modal = $("backup-modal");
    if (!modal) { switchView("shielded"); return; }
    modalSeedCache = "";
    modal.style.display = "flex";
    if ($("bak-modal-status")) $("bak-modal-status").textContent = "";
    if ($("bak-modal-grid")) { $("bak-modal-grid").style.display = "none"; $("bak-modal-grid").textContent = ""; }
    if ($("bak-modal-code-details")) $("bak-modal-code-details").style.display = "none";
    if ($("bak-modal-seed")) $("bak-modal-seed").textContent = "";
    if ($("btn-bak-modal-copy")) $("btn-bak-modal-copy").style.display = "none";
    if ($("bak-modal-reveal-ack")) $("bak-modal-reveal-ack").checked = false;
  }
  function closeBackupModal() {
    modalSeedCache = "";
    const modal = $("backup-modal");
    if (!modal) return;
    modal.style.display = "none";
    if ($("bak-modal-pass")) $("bak-modal-pass").value = "";
    if ($("bak-modal-pass2")) $("bak-modal-pass2").value = "";
    if ($("bak-modal-grid")) { $("bak-modal-grid").style.display = "none"; $("bak-modal-grid").textContent = ""; }
    if ($("bak-modal-code-details")) $("bak-modal-code-details").style.display = "none";
    if ($("bak-modal-seed")) $("bak-modal-seed").textContent = "";
    if ($("btn-bak-modal-copy")) $("btn-bak-modal-copy").style.display = "none";
    if ($("bak-modal-reveal-ack")) $("bak-modal-reveal-ack").checked = false;
  }
  function clearAllRevealedSecrets() {
    closeBackupModal();
    freshRecoveryCode = "";
    revealedRecoveryCode = "";
    if ($("onb-seed-grid")) $("onb-seed-grid").textContent = "";
    if ($("onb-seed-value")) $("onb-seed-value").textContent = "";
    if ($("out-sh-backup")) $("out-sh-backup").textContent = "";
    if ($("out-sh-audit")) $("out-sh-audit").textContent = "";
    if ($("out-stealth-comm")) $("out-stealth-comm").textContent = "";
    if ($("out-privacy-dial")) $("out-privacy-dial").textContent = "";
    if ($("sh-reveal-ack")) $("sh-reveal-ack").checked = false;
    if ($("btn-sh-copy-seed")) $("btn-sh-copy-seed").style.display = "none";
    if ($("btn-sh-hide-seed")) $("btn-sh-hide-seed").style.display = "none";
    [
      "onb-unlock-pass",
      "onb-create-pass",
      "onb-create-pass2",
      "onb-import-code",
      "onb-import-mcw-pass",
      "onb-import-pass",
      "sh-bak-pass",
      "sh-bak-pass2",
      "sh-restore-pass",
      "sh-restore-code",
      "st-auth-secret",
      "st-audit-key-hex",
      "st-scan-seed",
      "pd-circle-key",
    ].forEach((id) => {
      if ($(id)) $(id).value = "";
    });
    void clearSecretClipboardNow();
    stopClipboardCountdown();
  }

  if ($("btn-hero-send")) $("btn-hero-send").addEventListener("click", () => switchView("send"));
  if ($("btn-hero-receive")) $("btn-hero-receive").addEventListener("click", openReceiveModal);
  if ($("btn-hero-backup")) $("btn-hero-backup").addEventListener("click", openBackupModal);
  if ($("btn-hero-refresh")) $("btn-hero-refresh").addEventListener("click", refreshPortfolio);
  if ($("btn-receive-close")) $("btn-receive-close").addEventListener("click", closeReceiveModal);
  if ($("receive-modal")) $("receive-modal").addEventListener("click", (ev) => { if (ev.target === $("receive-modal")) closeReceiveModal(); });
  if ($("btn-bak-modal-close")) $("btn-bak-modal-close").addEventListener("click", closeBackupModal);
  if ($("backup-modal")) $("backup-modal").addEventListener("click", (ev) => { if (ev.target === $("backup-modal")) closeBackupModal(); });
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") {
      const rModal = $("receive-modal");
      if (rModal && rModal.style.display !== "none") closeReceiveModal();
      const bModal = $("backup-modal");
      if (bModal && bModal.style.display !== "none") closeBackupModal();
    }
  });
  if ($("btn-bak-modal-download")) {
    $("btn-bak-modal-download").addEventListener("click", async () => {
      const p1 = $("bak-modal-pass").value;
      const p2 = $("bak-modal-pass2").value;
      if (!p1 || p1.length < 8) { $("bak-modal-status").textContent = "Password must be at least 8 characters."; return; }
      if (p1 !== p2) { $("bak-modal-status").textContent = "Passwords do not match."; return; }
      $("bak-modal-status").textContent = "Encrypting wallet backup…";
      const res = await api("POST", "/api/v1/shielded/backup", { passphrase: p1, confirm: true });
      $("bak-modal-pass").value = "";
      $("bak-modal-pass2").value = "";
      if (!res.ok || !res.data || !res.data.mcw_base64) {
        $("bak-modal-status").textContent = (res.data && res.data.error) ? res.data.error : "Unlock or create a wallet first.";
        return;
      }
      const raw = window.atob(res.data.mcw_base64);
      const bytes = new Uint8Array(raw.length);
      for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
      const blob = new Blob([bytes], { type: "application/octet-stream" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = res.data.filename || "mastercoin-shielded-backup.mcw";
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(a.href);
      $("bak-modal-status").textContent = "Downloaded encrypted backup (" + a.download + ").";
      showToast("Encrypted backup downloaded");
    });
  }
  if ($("btn-bak-modal-reveal")) {
    $("btn-bak-modal-reveal").addEventListener("click", async () => {
      if (!$("bak-modal-reveal-ack").checked) {
        $("bak-modal-status").textContent = "Confirm you are alone before revealing your 24-word recovery phrase.";
        return;
      }
      $("bak-modal-status").textContent = "Fetching 24-word recovery phrase…";
      const res = await api("POST", "/api/v1/shielded/export-seed", { confirm_reveal_secret: true });
      if (!res.ok || !res.data || (!res.data.recovery_phrase && !res.data.recovery_code)) {
        $("bak-modal-status").textContent = (res.data && res.data.error) ? res.data.error : "Unlock or create a wallet first.";
        return;
      }
      modalSeedCache = res.data.recovery_phrase || res.data.recovery_code || "";
      if (res.data.recovery_phrase && $("bak-modal-grid")) {
        renderWordGrid($("bak-modal-grid"), res.data.recovery_phrase);
        $("bak-modal-grid").style.display = "";
      }
      if (res.data.recovery_code && $("bak-modal-seed")) {
        $("bak-modal-seed").textContent = res.data.recovery_code;
        if ($("bak-modal-code-details")) $("bak-modal-code-details").style.display = "";
      }
      $("btn-bak-modal-copy").style.display = "";
      $("bak-modal-status").textContent = "Store these 24 words offline — anyone with them can spend your funds.";
    });
  }
  if ($("btn-bak-modal-copy")) {
    $("btn-bak-modal-copy").addEventListener("click", async () => {
      if (!modalSeedCache) return;
      try {
        await copySecretWithAutoClear(modalSeedCache);
        showToast("24-word recovery phrase copied (auto-clears in 60s)");
      } catch (_) {
        showToast("Select and copy the words manually");
      }
    });
  }
  if ($("btn-receive-copy")) {
    $("btn-receive-copy").addEventListener("click", async () => {
      if (!receiveAddress) return;
      try {
        await navigator.clipboard.writeText(receiveAddress);
        showToast("Copied");
      } catch (_) {
        $("receive-status").textContent = "Copy manually: " + receiveAddress;
      }
    });
  }
  if ($("btn-receive-new-subaddr")) {
    $("btn-receive-new-subaddr").addEventListener("click", async () => {
      $("receive-status").textContent = "Deriving a fresh private subaddress\u2026";
      const res = await api("POST", "/api/v1/shielded/subaddress", { account: 0 });
      const d = res.data || {};
      const picked = pickUnifiedShieldedAddr(d) ||
        (typeof d.subaddress === "string" ? d.subaddress : "") ||
        (d.latest && typeof d.latest.address === "string" ? d.latest.address : "");
      if (res.ok && picked) {
        receiveAddress = picked;
        $("receive-address").textContent = picked;
        $("receive-status").textContent = "";
        renderReceiveQr(picked);
        showToast("New private subaddress ready");
      } else {
        $("receive-status").textContent = "Could not derive a subaddress. Technical details: " + pretty(res.data);
      }
    });
  }

  // First-run backup banner on Home: shown only for an ephemeral (non-persistent) wallet.
  async function refreshHomeBackupBanner() {
    const banner = $("home-backup-banner");
    if (!banner) return;
    let dismissed = false;
    try {
      dismissed = window.localStorage.getItem("mastercoin-desktop-backup-banner-dismissed") === "1";
    } catch (_) {}
    if (dismissed) { banner.style.display = "none"; return; }
    const res = await api("GET", "/api/v1/shielded/status");
    if (!res.ok || !res.data || res.data.persistent !== false) {
      banner.style.display = "none";
      return;
    }
    const fp = res.data.seed_fingerprint || "unknown";
    $("home-backup-text").textContent =
      "Back up your wallet: this wallet is in-memory only (seed fingerprint " + fp +
      "). Save your Recovery Code (mscseed1...) or an encrypted .mcw backup before restarting, or your keys are lost.";
    banner.style.display = "";
  }
  if ($("btn-home-backup-dismiss")) {
    $("btn-home-backup-dismiss").addEventListener("click", () => {
      try { window.localStorage.setItem("mastercoin-desktop-backup-banner-dismissed", "1"); } catch (_) {}
      $("home-backup-banner").style.display = "none";
    });
  }
  if ($("btn-home-backup-go")) {
    $("btn-home-backup-go").addEventListener("click", openBackupModal);
  }

  // MetaWallet 1-click Wallet Onboarding & Auto-Tor state
  let lastWalletSetup = null;
  let onboardingTab = "create";
  let showingSeedConfirmation = false;
  let escrowNetSynced = false;

  function renderOnboardingPanel() {
    const card = $("wallet-onboarding-card");
    if (!card || !lastWalletSetup) return;

    const pUnlock = $("onb-panel-unlock");
    const pCreate = $("onb-panel-create");
    const pImport = $("onb-panel-import");
    const pSeed = $("onb-panel-seed");
    const tabs = $("onb-tabs");

    if (showingSeedConfirmation) {
      card.style.display = "";
      if (tabs) tabs.style.display = "none";
      if (pUnlock) pUnlock.style.display = "none";
      if (pCreate) pCreate.style.display = "none";
      if (pImport) pImport.style.display = "none";
      if (pSeed) pSeed.style.display = "";
      if ($("onb-title")) $("onb-title").textContent = "Back Up Your Recovery Code";
      if ($("onb-subtitle")) $("onb-subtitle").textContent = "Your encrypted wallet is created and unlocked. Write this code down offline before continuing.";
      return;
    }

    if (lastWalletSetup.state === "ready") {
      card.style.display = "none";
      return;
    }

    card.style.display = "";
    if (pSeed) pSeed.style.display = "none";
    const exists = !!lastWalletSetup.wallet_file_exists;
    if ($("onb-create-overwrite-row")) $("onb-create-overwrite-row").style.display = exists ? "" : "none";
    if ($("onb-import-overwrite-row")) $("onb-import-overwrite-row").style.display = exists ? "" : "none";

    if (lastWalletSetup.state === "locked" && onboardingTab === "unlock") {
      if (tabs) tabs.style.display = "none";
      if (pUnlock) pUnlock.style.display = "";
      if (pCreate) pCreate.style.display = "none";
      if (pImport) pImport.style.display = "none";
      if ($("onb-title")) $("onb-title").textContent = "Unlock Your Mastercoin Wallet";
      if ($("onb-subtitle")) $("onb-subtitle").textContent = "Enter your local password to unlock your encrypted shielded wallet.";
      if ($("onb-wallet-path")) $("onb-wallet-path").textContent = lastWalletSetup.wallet_file || "";
    } else {
      if (tabs) tabs.style.display = "";
      if (pUnlock) pUnlock.style.display = "none";
      const isCreate = onboardingTab !== "import";
      if (pCreate) pCreate.style.display = isCreate ? "" : "none";
      if (pImport) pImport.style.display = isCreate ? "none" : "";
      if ($("tab-onb-create")) $("tab-onb-create").classList.toggle("active", isCreate);
      if ($("tab-onb-import")) $("tab-onb-import").classList.toggle("active", !isCreate);
      if ($("onb-title")) $("onb-title").textContent = isCreate ? "Create Your Private Wallet" : "Import Existing Wallet";
      if ($("onb-subtitle")) {
        $("onb-subtitle").textContent = isCreate
          ? "Pick a password to encrypt your keys locally — no terminal flags or manual tokens needed."
          : "Restore from a checksummed mscseed1... recovery code or an encrypted .mcw backup file.";
      }
    }
  }

  async function refreshWalletSetup() {
    const res = await api("GET", "/api/v1/wallet/setup");
    if (!res.ok || !res.data) return;
    lastWalletSetup = res.data;

    if (!showingSeedConfirmation) {
      if (lastWalletSetup.state === "locked" && onboardingTab !== "create" && onboardingTab !== "import") {
        onboardingTab = "unlock";
      } else if (lastWalletSetup.state === "locked" && !lastWalletSetup._userSwitched) {
        onboardingTab = "unlock";
      } else if (lastWalletSetup.state === "needs_setup" && onboardingTab === "unlock") {
        onboardingTab = "create";
      }
    }

    const lockBtn = $("btn-wallet-lock");
    if (lockBtn) {
      lockBtn.style.display = lastWalletSetup.managed_by_ui && lastWalletSetup.state === "ready" ? "" : "none";
    }

    const torBtn = $("btn-enable-tor");
    const torBadge = $("svc-tor-badge");
    if (torBadge && lastWalletSetup.tor) {
      const t = lastWalletSetup.tor;
      if (t.configured && t.active) {
        torBadge.textContent = "Tor: Active (" + t.addr + ")";
        torBadge.className = "badge emerald";
        if (torBtn) torBtn.style.display = "none";
      } else if (t.detected_addr) {
        torBadge.textContent = "Tor Ready (" + t.detected_kind + " " + t.detected_addr + ")";
        torBadge.className = "badge cyan";
        if (torBtn) { torBtn.textContent = "Enable Tor"; torBtn.style.display = ""; }
      } else if (t.binary_available) {
        torBadge.textContent = "Tor: Available (Off)";
        torBadge.className = "badge amber";
        if (torBtn) { torBtn.textContent = "Start Tor"; torBtn.style.display = ""; }
      } else {
        torBadge.textContent = "Privacy: Local-Only (Install Tor for .onion)";
        torBadge.className = "badge cyan";
        if (torBtn) torBtn.style.display = "none";
      }
    }

    renderOnboardingPanel();
  }

  if ($("tab-onb-create")) {
    $("tab-onb-create").addEventListener("click", () => {
      onboardingTab = "create";
      if (lastWalletSetup) lastWalletSetup._userSwitched = true;
      renderOnboardingPanel();
    });
  }
  if ($("tab-onb-import")) {
    $("tab-onb-import").addEventListener("click", () => {
      onboardingTab = "import";
      if (lastWalletSetup) lastWalletSetup._userSwitched = true;
      renderOnboardingPanel();
    });
  }
  if ($("btn-onb-switch-import")) {
    $("btn-onb-switch-import").addEventListener("click", () => {
      onboardingTab = "import";
      if (lastWalletSetup) lastWalletSetup._userSwitched = true;
      renderOnboardingPanel();
    });
  }

  async function doUnlockWallet() {
    const passEl = $("onb-unlock-pass");
    const pass = passEl ? passEl.value : "";
    if (!pass) {
      $("onb-status").textContent = "Enter your wallet password.";
      return;
    }
    $("onb-status").textContent = "Unlocking encrypted wallet…";
    const res = await api("POST", "/api/v1/wallet/unlock", { passphrase: pass });
    if (passEl) passEl.value = "";
    if (!res.ok) {
      $("onb-status").textContent = (res.data && res.data.error) ? res.data.error : "Could not unlock wallet.";
      return;
    }
    $("onb-status").textContent = "";
    showToast("Wallet unlocked");
    await Promise.all([refreshWalletSetup(), refreshHealth(), refreshShieldedStatus(), refreshPortfolio(), refreshHomeBackupBanner()]);
  }
  if ($("btn-onb-unlock")) $("btn-onb-unlock").addEventListener("click", doUnlockWallet);
  if ($("onb-unlock-pass")) {
    $("onb-unlock-pass").addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") { ev.preventDefault(); doUnlockWallet(); }
    });
  }

  if ($("btn-onb-create")) {
    $("btn-onb-create").addEventListener("click", async () => {
      const p1 = $("onb-create-pass").value;
      const p2 = $("onb-create-pass2").value;
      if (!p1 || p1.length < 8) {
        $("onb-status").textContent = "Choose a password with at least 8 characters.";
        return;
      }
      if (p1 !== p2) {
        $("onb-status").textContent = "Passwords do not match.";
        return;
      }
      const confirmOverwrite = !!($("onb-create-overwrite") && $("onb-create-overwrite").checked);
      $("onb-status").textContent = "Creating encrypted wallet & connecting…";
      const res = await api("POST", "/api/v1/wallet/create", {
        passphrase: p1,
        confirm_overwrite: confirmOverwrite,
      });
      $("onb-create-pass").value = "";
      $("onb-create-pass2").value = "";
      if (!res.ok) {
        $("onb-status").textContent = (res.data && res.data.error) ? res.data.error : "Could not create wallet.";
        return;
      }
      $("onb-status").textContent = "";
      freshRecoveryCode = (res.data && (res.data.recovery_phrase || res.data.recovery_code))
        ? (res.data.recovery_phrase || res.data.recovery_code)
        : "";
      if (freshRecoveryCode) {
        showingSeedConfirmation = true;
        if (res.data.recovery_phrase && $("onb-seed-grid")) {
          renderWordGrid($("onb-seed-grid"), res.data.recovery_phrase);
        }
        if ($("onb-seed-value")) {
          $("onb-seed-value").textContent = res.data.recovery_code || "";
        }
        $("onb-seed-saved-ack").checked = false;
        $("btn-onb-seed-done").disabled = true;
      }
      showToast("Private wallet created & connected");
      await Promise.all([refreshWalletSetup(), refreshHealth(), refreshShieldedStatus(), refreshPortfolio(), refreshHomeBackupBanner()]);
    });
  }

  if ($("onb-seed-saved-ack")) {
    $("onb-seed-saved-ack").addEventListener("change", () => {
      if ($("btn-onb-seed-done")) $("btn-onb-seed-done").disabled = !$("onb-seed-saved-ack").checked;
    });
  }
  if ($("btn-onb-copy-seed")) {
    $("btn-onb-copy-seed").addEventListener("click", async () => {
      if (!freshRecoveryCode) return;
      try {
        await copySecretWithAutoClear(freshRecoveryCode);
        showToast("24-word recovery phrase copied (auto-clears in 60s)");
      } catch (_) {
        showToast("Select and copy the phrase manually");
      }
    });
  }
  if ($("btn-onb-seed-done")) {
    $("btn-onb-seed-done").addEventListener("click", () => {
      showingSeedConfirmation = false;
      freshRecoveryCode = "";
      if ($("onb-seed-grid")) $("onb-seed-grid").textContent = "";
      if ($("onb-seed-value")) $("onb-seed-value").textContent = "";
      renderOnboardingPanel();
    });
  }

  if ($("btn-onb-import")) {
    $("btn-onb-import").addEventListener("click", async () => {
      const code = $("onb-import-code").value.trim();
      const fileInput = $("onb-import-file");
      const file = fileInput && fileInput.files && fileInput.files[0];
      const localPass = $("onb-import-pass").value;
      const mcwPass = $("onb-import-mcw-pass").value;
      const confirmOverwrite = !!($("onb-import-overwrite") && $("onb-import-overwrite").checked);
      if (!localPass || localPass.length < 8) {
        $("onb-status").textContent = "Set a local unlock password of at least 8 characters.";
        return;
      }
      const payload = { passphrase: localPass, confirm_overwrite: confirmOverwrite };
      if (file) {
        if (file.size > 65536) {
          $("onb-status").textContent = "Backup file is too large (max 64 KB).";
          return;
        }
        const buf = await file.arrayBuffer();
        payload.mcw_base64 = arrayBufferToBase64(buf);
        if (mcwPass) payload.mcw_passphrase = mcwPass;
      } else if (code) {
        if (code.toLowerCase().startsWith("mscseed1")) {
          payload.recovery_code = code;
        } else {
          payload.recovery_phrase = code;
        }
      } else {
        $("onb-status").textContent = "Enter a 24-word (or 12-word) recovery phrase, mscseed1... code, or choose a .mcw backup file.";
        return;
      }
      $("onb-status").textContent = "Importing & unlocking wallet…";
      const res = await api("POST", "/api/v1/wallet/import", payload);
      $("onb-import-code").value = "";
      $("onb-import-pass").value = "";
      $("onb-import-mcw-pass").value = "";
      if (fileInput) fileInput.value = "";
      if (!res.ok) {
        $("onb-status").textContent = (res.data && res.data.error) ? res.data.error : "Import failed.";
        return;
      }
      $("onb-status").textContent = "";
      showToast("Wallet imported & unlocked");
      await Promise.all([refreshWalletSetup(), refreshHealth(), refreshShieldedStatus(), refreshPortfolio(), refreshHomeBackupBanner()]);
    });
  }

  if ($("btn-wallet-lock")) {
    $("btn-wallet-lock").addEventListener("click", async () => {
      const res = await api("POST", "/api/v1/wallet/lock", {});
      if (!res.ok) {
        showToast((res.data && res.data.error) ? res.data.error : "Could not lock wallet");
        return;
      }
      showingSeedConfirmation = false;
      clearAllRevealedSecrets();
      onboardingTab = "unlock";
      showToast("Wallet locked");
      await Promise.all([refreshWalletSetup(), refreshHealth(), refreshPortfolio(), refreshHomeBackupBanner()]);
    });
  }

  if ($("btn-enable-tor")) {
    $("btn-enable-tor").addEventListener("click", async () => {
      const btn = $("btn-enable-tor");
      btn.disabled = true;
      btn.textContent = "Starting Tor…";
      const res = await api("POST", "/api/v1/tor/enable", {});
      btn.disabled = false;
      if (!res.ok) {
        btn.textContent = "Enable Tor";
        showToast((res.data && res.data.error) ? res.data.error : "Could not start Tor");
        return;
      }
      if (res.data && res.data.wallet_locked_for_tor) {
        showingSeedConfirmation = false;
        clearAllRevealedSecrets();
        showToast("Tor enabled on " + (res.data.socks5_addr || "localhost") + " — wallet locked; unlock again to route over Tor.");
        await Promise.all([refreshWalletSetup(), refreshHealth(), refreshPortfolio(), refreshHomeBackupBanner()]);
      } else if (res.data && res.data.restart_required) {
        showToast("Tor enabled on " + (res.data.socks5_addr || "localhost") + " — restart your external wallet daemon with --socks5.");
        await Promise.all([refreshWalletSetup(), refreshHealth()]);
      } else {
        showToast("Tor enabled on " + (res.data.socks5_addr || "localhost"));
        await Promise.all([refreshWalletSetup(), refreshHealth()]);
      }
    });
  }

  // Health
  async function refreshHealth() {
    const res = await api("GET", "/api/v1/health");
    if (!res.ok || !res.data || !res.data.services) {
      $("global-status").textContent = "Shell offline";
      return;
    }
    const s = res.data.services;
    const netName = res.data.network || "mainnet";
    if (!escrowNetSynced && $("cm-esc-net")) {
      const mapped = (netName === "signet" || netName === "testnet") ? "testnet" : (netName === "mainnet" ? "mainnet" : "regtest");
      $("cm-esc-net").value = mapped;
      escrowNetSynced = true;
    }
    const setCard = (idPrefix, info) => {
      $(idPrefix + "-status").textContent = info.reachable ? "Online" : "Offline";
      $(idPrefix + "-addr").textContent = info.addr;
    };
    setCard("svc-proxy", s.proxy);
    setCard("svc-shielded", s.shielded_wallet);
    setCard("svc-sponsor", s.sponsor);

    const up = [s.proxy.reachable, s.shielded_wallet.reachable, s.sponsor.reachable].filter(Boolean).length;
    const pill = $("global-status");
    const shieldedReady = !!(s.shielded_wallet && s.shielded_wallet.reachable && s.shielded_wallet.token_configured);
    if (uiMode() === "simple") {
      if (shieldedReady) {
        pill.textContent = "Wallet Ready · " + netName.charAt(0).toUpperCase() + netName.slice(1);
        pill.className = "pill ok";
      } else {
        pill.textContent = (lastWalletSetup && lastWalletSetup.wallet_file_exists) ? "Wallet Locked" : "Wallet Setup Needed";
        pill.className = "pill warn";
      }
    } else {
      pill.textContent = up + "/3 local daemons online";
      pill.className = "pill " + (up === 3 ? "ok" : "warn");
    }

    const torBadge = $("svc-tor-badge");
    if (torBadge && s.tor_socks5 && s.tor_socks5.configured) {
      if (s.tor_socks5.reachable) {
        torBadge.textContent = "Tor: Active (" + s.tor_socks5.addr + ")";
        torBadge.className = "badge emerald";
        if ($("btn-enable-tor")) $("btn-enable-tor").style.display = "none";
      } else {
        torBadge.textContent = "Tor SOCKS5: Configured (" + s.tor_socks5.addr + " offline)";
        torBadge.className = "badge amber";
      }
    }
  }

  // Unified Send Studio — Live Security & Cost Receipt
  function applySelectedContactAddress() {
    const selId = $("send-contact-select").value;
    if (!selId) return;
    const c = cachedContacts.find((x) => x.id === selId);
    if (!c) return;
    if (currentMode === "shielded_pq") {
      $("send-dest").value = c.shielded_json || "";
    } else if (currentMode === "qsb_l1") {
      $("send-dest").value = c.qsb_address || "";
    } else {
      $("send-dest").value = c.l1_address || "";
    }
  }

  async function refreshEstimate() {
    const payload = {
      mode: currentMode,
      fee_rate_sat_vb: parseInt($("send-fee-rate").value, 10) || 5,
      require_quantum_safe: $("opt-require-pq").checked,
      source_is_shielded: $("opt-source-shielded").checked,
      escrow_2of3: $("opt-escrow").checked,
      batched_epoch: $("opt-batched").checked,
      auditor_label: $("opt-auditor").value.trim(),
    };
    const res = await api("POST", "/api/v1/estimate", payload);
    if (!res.ok || !res.data || !res.data.ok) return;
    const e = res.data;
    lastEstimate = e;

    const pBadge = $("rcpt-privacy-badge");
    pBadge.textContent = e.privacy_badge;
    pBadge.className = "badge " + (e.mode === "shielded_pq" ? "emerald" : "amber");

    const qBadge = $("rcpt-quantum-badge");
    qBadge.textContent = e.quantum_badge;
    qBadge.className = "badge " + (e.quantum_safe ? "cyan" : "danger");

    $("rcpt-privacy-detail").textContent = e.privacy_detail;
    $("rcpt-vbytes").textContent = e.vbytes_est + " vB";
    $("rcpt-miner-fee").textContent = e.user_miner_fee_sats + " sat";
    $("rcpt-dust").textContent = e.user_dust_sats + " sat";
    $("rcpt-grind").textContent = "$" + e.qsb_grind_est_usd;
    $("rcpt-total").textContent = e.user_total_l1_sats + " sat";
    $("rcpt-compliance").textContent = e.compliance_summary;
    $("rcpt-crypto-stack").textContent = e.crypto_stack;

    const warnBox = $("rcpt-warnings");
    while (warnBox.firstChild) warnBox.removeChild(warnBox.firstChild);
    (e.warnings || []).forEach((msg) => {
      const div = document.createElement("div");
      div.className = "warn-item";
      div.textContent = msg;
      warnBox.appendChild(div);
    });

    const sendBtn = $("btn-studio-send");
    sendBtn.disabled = Boolean(e.blocked_by_quantum_guard);
    if (e.blocked_by_quantum_guard) {
      sendBtn.textContent = "Blocked by Quantum-Safe Guard";
    } else if (e.mode === "shielded_pq") {
      sendBtn.textContent = $("opt-batched").checked
        ? "Prove & Queue in Shuffled Epoch (0 vB)"
        : "Prove & Send Privately (0 vB)";
    } else if (e.mode === "qsb_l1") {
      sendBtn.textContent = "Prepare Quantum-Safe L1 Spend";
    } else if (e.mode === "gasless_l1") {
      sendBtn.textContent = "Prepare Gasless Sponsored Send";
    } else {
      sendBtn.textContent = "Prepare Public L1 Send";
    }
  }

  document.querySelectorAll("#rail-selector .rail-card").forEach((card) => {
    card.addEventListener("click", () => {
      currentMode = card.getAttribute("data-mode");
      document.querySelectorAll("#rail-selector .rail-card").forEach((c) => {
        c.classList.toggle("active", c === card);
      });
      applySelectedContactAddress();
      refreshEstimate();
    });
  });

  ["send-fee-rate", "opt-require-pq", "opt-batched", "opt-source-shielded", "opt-escrow", "opt-auditor"].forEach((id) => {
    $(id).addEventListener("input", refreshEstimate);
    $(id).addEventListener("change", refreshEstimate);
  });
  $("send-contact-select").addEventListener("change", applySelectedContactAddress);

  function isCanonicalStarkPrivate(s) {
    const t = (s || "").trim();
    if (!t) return false;
    const hasLower = /[a-z]/.test(t);
    const hasUpper = /[A-Z]/.test(t);
    if (hasLower && hasUpper) return false;
    const low = t.toLowerCase();
    const lens = { msc1: [63, 116], smsc1: [64, 117], tmsc1: [64, 117], rmsc1: [64, 117] };
    for (const prefix of Object.keys(lens)) {
      if (low.startsWith(prefix) && lens[prefix].includes(low.length)) return true;
    }
    return false;
  }

  function isShieldedAddr(s) {
    const t = (s || "").trim();
    if (t.startsWith("msc1:") || t.startsWith("MSC1:")) return false;
    const low = t.toLowerCase();
    return low.startsWith("msc1") || low.startsWith("smsc1") || low.startsWith("tmsc1") || low.startsWith("rmsc1");
  }

  function buildShieldedSendPayload(destText, assetId, amount, memo, batched) {
    const trimmed = (destText || "").trim();
    if (!trimmed) return { error: "Enter a recipient shielded address (msc1... / tmsc1... / rmsc1..., zero JSON)." };
    if (isCanonicalStarkPrivate(trimmed)) {
      return { error: "Canonical unified StarkPrivate recipients are not supported by Hybrid-PQ Send Studio." };
    }
    if (isShieldedAddr(trimmed)) {
      return {
        payload: {
          address: trimmed,
          asset_id: assetId,
          amount,
          memo: memo || "",
          batched: !!batched,
        },
      };
    }
    try {
      const recip = JSON.parse(trimmed);
      if (!recip || typeof recip !== "object" || Array.isArray(recip)) {
        return { error: "Recipient must be a single-string msc1... Shielded address (or legacy JSON)." };
      }
      return {
        payload: {
          spend_pk: recip.spend_pk || "",
          x25519_pk: recip.x25519_pk || "",
          mlkem768_ek: recip.mlkem768_ek || "",
          asset_id: assetId,
          amount,
          memo: memo || "",
          batched: !!batched,
        },
      };
    } catch (_) {
      return { error: "Shielded rail requires a universal msc1... address (or legacy Shielded JSON)." };
    }
  }

  let autoShieldTargetMsc1 = "";
  function updateQsbAutoShieldBanner() {
    const dest = $("qsb-live-dest") ? $("qsb-live-dest").value.trim() : "";
    const box = $("qsb-auto-shield-box");
    if (!box) return;
    if (isShieldedAddr(dest)) {
      autoShieldTargetMsc1 = dest;
      box.style.display = "block";
    } else {
      box.style.display = "none";
    }
  }
  if ($("qsb-live-dest")) {
    $("qsb-live-dest").addEventListener("input", updateQsbAutoShieldBanner);
    $("qsb-live-dest").addEventListener("change", updateQsbAutoShieldBanner);
  }

  function parseAssetId(inputEl, fallback) {
    const n = parseInt(inputEl && inputEl.value, 10);
    return Number.isInteger(n) && n >= 0 ? n : fallback;
  }

  // Exact human-decimal -> atomic (8dp) conversion via BigInt string math.
  // Returns a Number (atomic units fit the existing API payloads), or null
  // for negative / >8dp / NaN / unsafe-overflow input. Mirrors
  // parse_decimal_to_atomic in rust/crates/mastercoin-desktop/src/ux.rs.
  function decimalToAtomic(raw) {
    const t = (raw || "").trim();
    if (!t || t.startsWith("-") || t.startsWith("+")) return null;
    const parts = t.split(".");
    if (parts.length > 2) return null;
    const whole = parts[0] || "0";
    const frac = parts[1] || "";
    if (!/^\d*$/.test(whole) || !/^\d*$/.test(frac)) return null;
    if (frac.length > 8) return null;
    if (!whole && !frac) return null;
    const atomic = BigInt(whole || "0") * 100000000n + BigInt((frac + "00000000").slice(0, 8) || "0");
    if (atomic > BigInt(Number.MAX_SAFE_INTEGER)) return null;
    return Number(atomic);
  }

  function formatAtomicHuman(atomic) {
    const a = BigInt(atomic);
    const whole = a / 100000000n;
    const frac = (a % 100000000n).toString().padStart(8, "0").replace(/0+$/, "");
    return frac ? whole.toString() + "." + frac : whole.toString();
  }

  // Rail auto-detection from a pasted address (job 1845 item 3).
  function detectRail(addr) {
    const t = (addr || "").trim();
    const low = t.toLowerCase();
    if (isCanonicalStarkPrivate(t)) {
      return { rail: "stark_private", label: "STARK private (unsupported in Hybrid-PQ Send)" };
    }
    if (low.startsWith("msc1") || low.startsWith("smsc1") || low.startsWith("tmsc1") || low.startsWith("rmsc1")) {
      return { rail: "shielded_pq", label: "Private PQ (Shielded)" };
    }
    if (low.startsWith("qs1") || low.startsWith("qst1") || low.startsWith("qsbt1")) {
      return { rail: "qsb_l1", label: "QSB (Quantum-Safe L1)" };
    }
    if (low.startsWith("bc1") || low.startsWith("tb1") || t.startsWith("1") || t.startsWith("3")) {
      return { rail: "public_l1", label: "L1 (Bitcoin / Mastercoin)" };
    }
    return null;
  }

  function updateSendRailBadge() {
    const badge = $("send-rail-badge");
    if (!badge) return;
    const detected = detectRail($("send-dest") ? $("send-dest").value : "");
    badge.textContent = detected ? "Rail: " + detected.label : "Rail: —";
  }
  if ($("send-dest")) {
    $("send-dest").addEventListener("input", updateSendRailBadge);
    $("send-dest").addEventListener("change", updateSendRailBadge);
  }

  $("btn-studio-send").addEventListener("click", async () => {
    if (lastEstimate && lastEstimate.blocked_by_quantum_guard) {
      $("out-studio-send").textContent = "Blocked by Require Quantum-Safe guardrail.";
      return;
    }
    const dest = $("send-dest").value.trim();
    const assetId = parseAssetId($("send-asset"), 1);
    const amount = decimalToAtomic($("send-amount").value);
    if (!dest || amount === null || amount <= 0) {
      $("out-studio-send").textContent = "Enter a destination and a positive amount (human decimal, max 8 decimal places).";
      return;
    }
    if (currentMode === "shielded_pq") {
      const batched = $("opt-batched").checked;
      const built = buildShieldedSendPayload(dest, assetId, amount, $("send-memo").value || "", batched);
      if (built.error) {
        $("out-studio-send").textContent = built.error;
        return;
      }
      $("out-studio-send").textContent = batched
        ? "Generating 64-bit Bulletproof + Triptych proof and queueing in shuffled epoch batch…"
        : "Generating 64-bit Bulletproof + Triptych proof and submitting to shielded pool…";
      const res = await api("POST", "/api/v1/shielded/send", built.payload);
      showTechnical("out-studio-send", res.ok ? "Done - your private send was submitted." : "That send did not go through - see Technical details.", res.data);
      if (res.ok) showToast("Sent");
    } else if (currentMode === "qsb_l1") {
      if ($("qsb-live-dest") && dest) {
        $("qsb-live-dest").value = dest;
        updateQsbAutoShieldBanner();
      }
      switchView("quantum-wizard");
      $("out-studio-send").textContent = isShieldedAddr(dest)
        ? "Detected msc1... Shielded recipient — opened 2-Hop Private QSB Auto-Shield Bridge in Quantum Spend Wizard."
        : "Opened the 1-Click Quantum-Safe Spend Wizard.";
    } else {
      $("out-studio-send").textContent = pretty({
        rail: currentMode,
        destination: dest,
        asset_id: assetId,
        amount,
        receipt: lastEstimate,
        next_step: "Sign offline with `mastercoin-tx` (or Mastercoin-Qt Send tab) and broadcast via `mastercoin-proxy` or `mastercoin-sponsor`.",
      });
    }
  });

  // Live 1-Click QSB Wallet RPC Controls
  if ($("btn-qsb-pool")) {
    $("btn-qsb-pool").addEventListener("click", async () => {
      $("out-qsb-live").textContent = "Checking local QSB pre-generation pool…";
      const res = await api("GET", "/api/v1/qsb/status");
      $("out-qsb-live").textContent = pretty(res.data);
    });
  }
  if ($("btn-qsb-create")) {
    $("btn-qsb-create").addEventListener("click", async () => {
      $("out-qsb-live").textContent = "Creating fresh Quantum-Safe QSB address…";
      const res = await api("POST", "/api/v1/qsb/create", {});
      $("out-qsb-live").textContent = pretty(res.data);
      const addr = res.data && res.data.result && res.data.result.address;
      if (addr && $("qsb-live-addr")) $("qsb-live-addr").value = addr;
    });
  }
  if ($("btn-qsb-fund")) {
    $("btn-qsb-fund").addEventListener("click", async () => {
      const qsbId = $("qsb-live-addr").value.trim();
      const amountSats = decimalToAtomic($("qsb-live-amt").value);
      if (!qsbId || amountSats === null || amountSats < 30000 || amountSats > 2100000000000000) {
        $("out-qsb-live").textContent = "Enter a valid QSB address and exact BTC amount between 0.0003 and 21000000 (max 8 decimal places).";
        return;
      }
      const amountBtcStr = formatAtomicHuman(amountSats);
      if (!window.confirm("Fund QSB address " + qsbId + " with " + amountBtcStr + " BTC?")) return;
      $("out-qsb-live").textContent = "Funding QSB address via local wallet…";
      const res = await api("POST", "/api/v1/qsb/fund", {
        qsb_id: qsbId,
        amount_btc: amountBtcStr,
        confirm: true,
      });
      $("out-qsb-live").textContent = pretty(res.data);
      if (res.data && res.data.result && res.data.result.txid) {
        $("qsb-live-txid").value = res.data.result.txid;
        $("qsb-live-vout").value = String(res.data.result.vout || 0);
      }
    });
  }
  async function exportQsbBundleForDest(destination) {
    const txid = $("qsb-live-txid").value.trim();
    const vout = parseInt($("qsb-live-vout").value, 10) || 0;
    if (txid.length !== 64 || !destination) {
      $("out-qsb-live").textContent = "Enter a 64-hex funded QSB txid and destination address first.";
      return;
    }
    if (isShieldedAddr(destination)) {
      updateQsbAutoShieldBanner();
      $("out-qsb-live").textContent =
        "Shielded msc1... recipient detected! Enter your Signet Shielded Bridge deposit address in the Auto-Shield panel above and click 'Hop 1: Export QSB -> Bridge Bundle'.";
      return;
    }
    $("out-qsb-live").textContent = "Exporting & zero-secret auditing public GPU grind bundle…";
    const res = await api("POST", "/api/v1/qsb/export-grind", {
      txid,
      vout,
      destination,
      provider: wizProvider,
    });
    $("out-qsb-live").textContent = pretty(res.data);
    if (res.ok && res.data && res.data.bundle) {
      $("wiz-bundle").value = JSON.stringify(res.data.bundle, null, 2);
      $("btn-wiz-audit").click();
    }
  }
  if ($("btn-qsb-export")) {
    $("btn-qsb-export").addEventListener("click", () => {
      exportQsbBundleForDest($("qsb-live-dest").value.trim());
    });
  }
  if ($("btn-qsb-hop1-export")) {
    $("btn-qsb-hop1-export").addEventListener("click", () => {
      const bridgeDest = $("qsb-bridge-deposit").value.trim();
      if (!bridgeDest || isShieldedAddr(bridgeDest)) {
        $("out-qsb-live").textContent = "Enter a Bitcoin L1 Signet Shielded Bridge deposit address (tb1q... or qsbt1...) for Hop 1.";
        return;
      }
      exportQsbBundleForDest(bridgeDest);
    });
  }
  if ($("btn-qsb-hop2-shielded")) {
    $("btn-qsb-hop2-shielded").addEventListener("click", () => {
      const target = autoShieldTargetMsc1 || $("qsb-live-dest").value.trim();
      if (!isShieldedAddr(target)) {
        $("out-qsb-live").textContent = "Paste the recipient's msc1... Shielded address first.";
        return;
      }
      currentMode = "shielded_pq";
      document.querySelectorAll("#rail-grid .rail-card").forEach((c) => {
        c.classList.toggle("active", c.getAttribute("data-mode") === "shielded_pq");
      });
      $("send-dest").value = target;
      switchView("send-studio");
      refreshEstimate();
      $("out-studio-send").textContent =
        "Hop 2 ready: sync your Shielded pool once the Bridge credits your deposit, then click 'Prove & Send Privately' to pay " + target.slice(0, 24) + "…";
    });
  }
  if ($("btn-qsb-sign-spend")) {
    $("btn-qsb-sign-spend").addEventListener("click", async () => {
      const txid = $("qsb-live-txid").value.trim();
      const vout = parseInt($("qsb-live-vout").value, 10) || 0;
      const rawDest = $("qsb-live-dest").value.trim();
      const destination = isShieldedAddr(rawDest) && $("qsb-bridge-deposit")
        ? $("qsb-bridge-deposit").value.trim()
        : rawDest;
      const locktime = parseInt($("wiz-locktime").value, 10);
      const r1 = $("wiz-r1").value.trim();
      const r2 = $("wiz-r2").value.trim();
      if (txid.length !== 64 || !destination || !Number.isInteger(locktime)) {
        $("out-wiz-assemble").textContent = "Fill Funded QSB txid, L1/Bridge destination (top panel), solved nLockTime, and Round 1/2 HORS indices first.";
        return;
      }
      $("out-wiz-assemble").textContent = "Signing Quantum-Safe spend inside local wallet (private HORS preimages stay local)…";
      const res = await api("POST", "/api/v1/qsb/spend", {
        txid,
        vout,
        destination,
        locktime,
        round1_indices: r1,
        round2_indices: r2,
      });
      $("out-wiz-assemble").textContent = pretty(res.data);
    });
  }

  // 4-Step Guided Quantum Spend Wizard
  let wizProvider = "morpheus";
  document.querySelectorAll("#qsb-provider-grid .rail-card").forEach((card) => {
    card.addEventListener("click", () => {
      wizProvider = card.getAttribute("data-provider") || "morpheus";
      document.querySelectorAll("#qsb-provider-grid .rail-card").forEach((c) => {
        c.classList.toggle("active", c === card);
      });
    });
  });

  $("btn-wiz-audit").addEventListener("click", async () => {
    const bundleText = $("wiz-bundle").value.trim();
    if (!bundleText) {
      $("wiz-audit-banner").textContent = "Paste your public-only grind_bundle.json first.";
      return;
    }
    $("wiz-audit-banner").textContent = "Auditing bundle for secret keys…";
    const res = await api("POST", "/api/v1/qsb/wizard-audit", {
      provider: wizProvider,
      bundle_json: bundleText,
    });
    if (!res.ok || !res.data || !res.data.ok) {
      const msg = (res.data && res.data.error) ? res.data.error : "Audit failed.";
      $("wiz-audit-banner").textContent = msg;
      $("wiz-audit-banner").className = "warn-item";
      $("out-wiz-export").textContent = "Refused to export — fix the error above before sending anything to a GPU.";
      return;
    }
    const d = res.data;
    $("wiz-audit-banner").className = "compliance-box";
    $("wiz-audit-banner").textContent =
      "SAFE: ZERO PRIVATE KEYS DETECTED — " + d.provider_label +
      " | Est. Time: " + d.time_est +
      " | Est. Cost: " + d.cost_est +
      " | " + d.privacy_note;
    $("out-wiz-export").textContent =
      "# Funding UTXO: " + d.funding_txid + "\n" +
      "# Destination:  " + d.dest_address + "\n" +
      "# Run locally to generate your compact QSB1: copy-paste token:\n" +
      d.next_cmd;
  });

  function buildWizardAssembleCmd() {
    const seq = $("wiz-seq").value.trim();
    const lt = $("wiz-locktime").value.trim();
    const r1 = $("wiz-r1").value.trim();
    const r2 = $("wiz-r2").value.trim();
    if (!/^\d+$/.test(seq) || !/^\d+$/.test(lt) || !r1 || !r2) {
      return null;
    }
    let cleanR1, cleanR2;
    try {
      const p1 = JSON.parse(r1);
      const p2 = JSON.parse(r2);
      const validIdx = (arr) =>
        Array.isArray(arr) &&
        arr.length > 0 &&
        arr.every((x) => Number.isInteger(x) && x >= 0 && x <= 1024);
      if (!validIdx(p1) || !validIdx(p2)) {
        return null;
      }
      cleanR1 = JSON.stringify(p1);
      cleanR2 = JSON.stringify(p2);
    } catch (_) {
      return null;
    }
    return (
      "python3 contrib/mastercoin/qsb/qsb_signet_grind.py assemble \\\n" +
      "  --bundle grind_bundle.json \\\n" +
      "  --sequence " + seq + " \\\n" +
      "  --locktime " + lt + " \\\n" +
      "  --round1-indices '" + cleanR1 + "' \\\n" +
      "  --round2-indices '" + cleanR2 + "' \\\n" +
      "  --test-accept"
    );
  }

  $("btn-wiz-build-cmd").addEventListener("click", () => {
    const cmd = buildWizardAssembleCmd();
    if (!cmd) {
      $("out-wiz-assemble").textContent = "Enter valid nSequence, nLockTime, and JSON arrays for Round 1 & Round 2 indices first.";
      return;
    }
    $("out-wiz-assemble").textContent = cmd;
  });

  $("btn-wiz-copy-cmd").addEventListener("click", async () => {
    const cmd = buildWizardAssembleCmd();
    if (!cmd) {
      $("out-wiz-assemble").textContent = "Generate a valid command first.";
      return;
    }
    $("out-wiz-assemble").textContent = cmd;
    if (navigator.clipboard) {
      try { await navigator.clipboard.writeText(cmd); } catch (_) {}
    }
  });

  // Unified Contact Book
  function renderContacts() {
    const sel = $("send-contact-select");
    const prev = sel.value;
    while (sel.options.length > 1) sel.remove(1);
    cachedContacts.forEach((c) => {
      const opt = document.createElement("option");
      opt.value = c.id;
      const rails = [c.l1_address ? "L1" : "", c.shielded_json ? "PQ" : "", c.qsb_address ? "QSB" : ""].filter(Boolean).join("/");
      opt.textContent = c.name + (rails ? " [" + rails + "]" : "");
      sel.appendChild(opt);
    });
    sel.value = prev;

    const list = $("contacts-list");
    while (list.firstChild) list.removeChild(list.firstChild);
    if (cachedContacts.length === 0) {
      const p = document.createElement("p");
      p.className = "muted";
      p.textContent = "No contacts yet — add one on the left to unlock 1-click multi-rail sending.";
      list.appendChild(p);
      return;
    }

    cachedContacts.forEach((c) => {
      const item = document.createElement("div");
      item.className = "contact-item";

      const head = document.createElement("div");
      head.className = "contact-head";
      const title = document.createElement("strong");
      title.textContent = c.name;
      head.appendChild(title);

      const badges = document.createElement("div");
      badges.className = "row";
      if (c.shielded_json) {
        const b = document.createElement("span");
        b.className = "badge emerald";
        b.textContent = "PQ Shielded";
        badges.appendChild(b);
      }
      if (c.qsb_address) {
        const b = document.createElement("span");
        b.className = "badge cyan";
        b.textContent = "QSB L1";
        badges.appendChild(b);
      }
      if (c.l1_address) {
        const b = document.createElement("span");
        b.className = "badge amber";
        b.textContent = "Public L1";
        badges.appendChild(b);
      }
      head.appendChild(badges);
      item.appendChild(head);

      if (c.notes) {
        const note = document.createElement("div");
        note.className = "muted";
        note.textContent = c.notes;
        item.appendChild(note);
      }

      const actions = document.createElement("div");
      actions.className = "row";
      const sendBtn = document.createElement("button");
      sendBtn.className = "btn";
      sendBtn.type = "button";
      sendBtn.textContent = "Send to " + c.name;
      sendBtn.addEventListener("click", () => {
        $("send-contact-select").value = c.id;
        applySelectedContactAddress();
        switchView("send");
      });
      const delBtn = document.createElement("button");
      delBtn.className = "btn secondary";
      delBtn.type = "button";
      delBtn.textContent = "Delete";
      delBtn.addEventListener("click", async () => {
        const res = await api("POST", "/api/v1/contacts/delete", { id: c.id });
        if (res.ok && res.data && res.data.contacts) {
          cachedContacts = res.data.contacts;
          renderContacts();
        }
      });
      actions.appendChild(sendBtn);
      actions.appendChild(delBtn);
      item.appendChild(actions);
      list.appendChild(item);
    });
  }

  async function refreshContacts() {
    const res = await api("GET", "/api/v1/contacts");
    if (res.ok && res.data && Array.isArray(res.data.contacts)) {
      cachedContacts = res.data.contacts;
      renderContacts();
    }
  }

  $("btn-ct-save").addEventListener("click", async () => {
    const payload = {
      name: $("ct-name").value.trim(),
      l1_address: $("ct-l1").value.trim(),
      shielded_json: $("ct-shielded").value.trim(),
      qsb_address: $("ct-qsb").value.trim(),
      notes: $("ct-notes").value.trim(),
    };
    const res = await api("POST", "/api/v1/contacts", payload);
    if (!res.ok) {
      $("out-ct-msg").textContent = pretty(res.data);
      return;
    }
    cachedContacts = res.data.contacts || [];
    renderContacts();
    $("out-ct-msg").textContent = "Saved contact '" + payload.name + "' cleanly.";
  });

  $("btn-ct-export").addEventListener("click", async () => {
    const card = pretty({
      schema: "mastercoin-contact-v1",
      name: $("ct-name").value.trim(),
      l1_address: $("ct-l1").value.trim(),
      shielded_json: $("ct-shielded").value.trim(),
      qsb_address: $("ct-qsb").value.trim(),
      notes: $("ct-notes").value.trim(),
    });
    $("out-ct-msg").textContent = card;
    if (navigator.clipboard) {
      try { await navigator.clipboard.writeText(card); } catch (_) {}
    }
  });

  // L1 Mastercoin
  $("btn-l1-info").addEventListener("click", async () => {
    $("out-l1-info").textContent = "Querying omni_getinfo…";
    const res = await api("POST", "/api/v1/l1/rpc", { jsonrpc: "1.0", id: 1, method: "omni_getinfo", params: [] });
    showTechnical("out-l1-info", res.ok ? "Node info loaded." : "Could not load node info - see Technical details.", res.data);
  });

  $("btn-l1-prop").addEventListener("click", async () => {
    const id = parseInt($("l1-prop-id").value, 10) || 1;
    $("out-l1-lookup").textContent = "Querying property #" + id + "…";
    const res = await api("POST", "/api/v1/l1/rpc", { jsonrpc: "1.0", id: 2, method: "omni_getproperty", params: [id] });
    showTechnical("out-l1-lookup", res.ok ? "Property loaded." : "Property lookup failed - see Technical details.", res.data);
  });

  $("btn-l1-addr").addEventListener("click", async () => {
    const addr = $("l1-addr").value.trim();
    if (!addr) {
      $("out-l1-lookup").textContent = "Enter an address first.";
      return;
    }
    $("out-l1-lookup").textContent = "Querying balances…";
    const res = await api("POST", "/api/v1/l1/rpc", {
      jsonrpc: "1.0",
      id: 3,
      method: "omni_getallbalancesforaddress",
      params: [addr],
    });
    showTechnical("out-l1-lookup", res.ok ? "Balances loaded." : "Balance lookup failed - see Technical details.", res.data);
  });

  // Shielded Layer
  let lastMsc1Address = "";
  function pickUnifiedShieldedAddr(data) {
    if (!data || typeof data !== "object") return "";
    if (typeof data.unified_address === "string" && data.unified_address) return data.unified_address;
    if (typeof data.address === "string" && data.address) return data.address;
    return "";
  }
  async function refreshShielded() {
    $("out-sh-state").textContent = "Loading shielded address and balances…";
    const [addr, bal] = await Promise.all([
      api("GET", "/api/v1/shielded/address"),
      api("GET", "/api/v1/shielded/balance"),
    ]);
    const picked = pickUnifiedShieldedAddr(addr.data);
    if (picked) {
      lastMsc1Address = picked;
    }
    showTechnical("out-sh-state", picked ? "Your private address and balances are up to date." : "Shielded wallet not connected - see Technical details.", { address: addr.data, balance: bal.data });
  }

  $("btn-sh-refresh").addEventListener("click", refreshShielded);
  if ($("btn-sh-copy-msc1")) {
    $("btn-sh-copy-msc1").addEventListener("click", async () => {
      if (!lastMsc1Address) {
        const addr = await api("GET", "/api/v1/shielded/address");
        const picked = pickUnifiedShieldedAddr(addr.data);
        if (picked) {
          lastMsc1Address = picked;
        }
      }
      if (!lastMsc1Address) {
        $("out-sh-state").textContent = "Connect mastercoin-shielded to copy your msc1... address.";
        return;
      }
      try {
        await navigator.clipboard.writeText(lastMsc1Address);
        $("out-sh-state").textContent = "Copied single-string Shielded address (interoperable with Mastercoin-Qt):\n" + lastMsc1Address;
        showToast("Copied");
      } catch (_) {
        $("out-sh-state").textContent = "Your single-string Shielded address (copy manually):\n" + lastMsc1Address;
      }
    });
  }
  $("btn-sh-sync").addEventListener("click", async () => {
    $("out-sh-state").textContent = "Syncing shielded pool…";
    const res = await api("POST", "/api/v1/shielded/sync", {});
    showTechnical("out-sh-state", res.ok ? "Synced." : "Sync did not complete - see Technical details.", res.data);
    if (res.ok) showToast("Synced");
  });
  $("btn-sh-cover").addEventListener("click", async () => {
    const assetId = parseAssetId($("sh-asset"), 1);
    $("out-sh-state").textContent = "Proving & queueing uniform 2-output cover traffic for asset #" + assetId + "…";
    const res = await api("POST", "/api/v1/shielded/cover", { asset_id: assetId });
    showTechnical("out-sh-state", res.ok ? "Cover traffic queued." : "Cover traffic was not queued - see Technical details.", res.data);
  });
  $("btn-sh-audit").addEventListener("click", async () => {
    if (!window.confirm("Export read-only incoming auditor view key? It grants visibility of incoming notes/memos without spend authority.")) {
      return;
    }
    const res = await api("GET", "/api/v1/shielded/audit-key");
    showTechnical("out-sh-state", res.ok ? "Auditor view key exported - keep it private." : "Audit-key export failed - see Technical details.", res.data);
  });
  $("btn-sh-send").addEventListener("click", async () => {
    const amount = parseInt($("sh-amount").value, 10) || 0;
    if (amount <= 0) {
      $("out-sh-send").textContent = "Enter a positive transfer amount.";
      return;
    }
    const batched = $("sh-batched").checked;
    const built = buildShieldedSendPayload(
      $("sh-recipient").value,
      parseAssetId($("sh-asset"), 1),
      amount,
      $("sh-memo").value || "",
      batched
    );
    if (built.error) {
      $("out-sh-send").textContent = built.error;
      return;
    }
    $("out-sh-send").textContent = batched
      ? "Proving 64-bit Bulletproof + Triptych transfer for shuffled epoch batch…"
      : "Proving 64-bit Bulletproof + Triptych transfer…";
    const res = await api("POST", "/api/v1/shielded/send", built.payload);
    showTechnical("out-sh-send", res.ok ? "Done - your private transfer was submitted." : "That transfer did not go through - see Technical details.", res.data);
    if (res.ok) showToast("Sent");
  });

  function renderSubaddressList(items) {
    const container = $("sh-subaddr-list");
    if (!container) return;
    while (container.firstChild) {
      container.removeChild(container.firstChild);
    }
    if (!Array.isArray(items) || items.length === 0) return;
    for (const item of items) {
      if (!item || typeof item.address !== "string") continue;
      const row = document.createElement("div");
      row.className = "row";
      row.style.marginTop = "8px";
      row.style.alignItems = "center";

      const badge = document.createElement("span");
      badge.className = "badge cyan";
      badge.textContent = "Acct #" + String(item.account ?? 0) + " · #" + String(item.index ?? 0);

      const code = document.createElement("code");
      code.style.flex = "1";
      code.style.overflow = "hidden";
      code.style.textOverflow = "ellipsis";
      code.style.whiteSpace = "nowrap";
      code.title = item.address;
      code.textContent = item.address.length > 44
        ? item.address.slice(0, 24) + "…" + item.address.slice(-16)
        : item.address;

      const copyBtn = document.createElement("button");
      copyBtn.type = "button";
      copyBtn.className = "btn secondary";
      copyBtn.textContent = "Copy";
      copyBtn.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(item.address);
          $("out-sh-subaddrs").textContent =
            "Copied subaddress (" + String(item.account ?? 0) + ":" + String(item.index ?? 0) + "):\n" + item.address;
        } catch (_) {
          $("out-sh-subaddrs").textContent =
            "Subaddress (" + String(item.account ?? 0) + ":" + String(item.index ?? 0) + ") — copy manually:\n" + item.address;
        }
      });

      row.appendChild(badge);
      row.appendChild(code);
      row.appendChild(copyBtn);
      container.appendChild(row);
    }
  }

  async function refreshSubaddresses(latest) {
    const listRes = await api("GET", "/api/v1/shielded/subaddresses");
    if (listRes.data && Array.isArray(listRes.data.issued_subaddresses)) {
      renderSubaddressList(listRes.data.issued_subaddresses);
    }
    if (latest) {
      $("out-sh-subaddrs").textContent = pretty({ latest, subaddresses: listRes.data });
    } else {
      $("out-sh-subaddrs").textContent = pretty(listRes.data);
    }
  }

  if ($("btn-sh-new-subaddr")) {
    $("btn-sh-new-subaddr").addEventListener("click", async () => {
      const acctEl = $("sh-subaddr-account");
      if (acctEl && acctEl.validity && acctEl.validity.badInput) {
        $("out-sh-subaddrs").textContent = "Account must be a non-negative integer (0..4294967295).";
        return;
      }
      const acctRaw = (acctEl && acctEl.value.trim()) || "0";
      if (!/^\d+$/.test(acctRaw)) {
        $("out-sh-subaddrs").textContent = "Account must be a non-negative integer (0..4294967295).";
        return;
      }
      const account = Number(acctRaw);
      if (!Number.isSafeInteger(account) || account < 0 || account > 4294967295) {
        $("out-sh-subaddrs").textContent = "Account must be in 0..4294967295.";
        return;
      }
      $("out-sh-subaddrs").textContent = "Deriving fresh unlinkable PQ subaddress for account #" + account + "…";
      const res = await api("POST", "/api/v1/shielded/subaddress", { account });
      if (res.data && res.data.ok) {
        await refreshSubaddresses(res.data);
      } else {
        $("out-sh-subaddrs").textContent = pretty(res.data);
      }
    });
  }

  if ($("btn-sh-list-subaddrs")) {
    $("btn-sh-list-subaddrs").addEventListener("click", async () => {
      $("out-sh-subaddrs").textContent = "Loading issued subaddresses and per-account balances…";
      await refreshSubaddresses(null);
    });
  }

  // Private Commerce & Settlement (Default)
  $("btn-cm-priv-pay").addEventListener("click", async () => {
    const amount = parseInt($("cm-priv-amount").value, 10) || 0;
    if (amount <= 0) {
      $("out-cm-priv-pay").textContent = "Enter a positive payment amount.";
      return;
    }
    const batched = $("cm-priv-batched").checked;
    const built = buildShieldedSendPayload(
      $("cm-priv-recipient").value,
      parseAssetId($("cm-priv-asset"), 1),
      amount,
      $("cm-priv-memo").value || "",
      batched
    );
    if (built.error) {
      $("out-cm-priv-pay").textContent = built.error;
      return;
    }
    $("out-cm-priv-pay").textContent = batched
      ? "Proving private checkout payment & queueing in shuffled epoch batch…"
      : "Proving private checkout payment…";
    const res = await api("POST", "/api/v1/shielded/send", built.payload);
    $("out-cm-priv-pay").textContent = pretty(res.data);
  });

  $("btn-cm-cover").addEventListener("click", async () => {
    const assetId = parseAssetId($("cm-priv-asset"), 1);
    $("out-cm-priv-pay").textContent = "Proving & queueing uniform 2-output cover traffic for asset #" + assetId + "…";
    const res = await api("POST", "/api/v1/shielded/cover", { asset_id: assetId });
    $("out-cm-priv-pay").textContent = pretty(res.data);
  });

  $("btn-cm-priv-escrow").addEventListener("click", async () => {
    const propId = parseInt($("cm-esc-prop").value, 10);
    const amount = parseInt($("cm-esc-amt").value, 10);
    if (!Number.isInteger(propId) || propId <= 0) {
      $("out-cm-priv-escrow").textContent = "Enter a positive Property ID.";
      return;
    }
    if (!Number.isInteger(amount) || amount <= 0) {
      $("out-cm-priv-escrow").textContent = "Enter a positive escrow amount.";
      return;
    }
    const payload = {
      buyer_pubkey: $("cm-esc-buyer").value.trim(),
      seller_pubkey: $("cm-esc-seller").value.trim(),
      agent_pubkey: $("cm-esc-agent").value.trim(),
      property_id: propId,
      amount,
      network: $("cm-esc-net").value || "regtest",
    };
    const nonce = $("cm-esc-nonce").value.trim();
    if (nonce) {
      payload.trade_nonce = nonce;
    }
    $("out-cm-priv-escrow").textContent = "Deriving fresh unlinkable per-trade ephemeral 2-of-3 escrow…";
    const res = await api("POST", "/api/v1/commerce/private-escrow", payload);
    $("out-cm-priv-escrow").textContent = pretty(res.data);
  });

  // Private Web of Trust (Sellers, Arbiters & Operators)
  $("btn-wot-eval").addEventListener("click", async () => {
    const pubkey = $("wot-eval-pubkey").value.trim();
    const role = $("wot-eval-role").value || "seller";
    if (!pubkey) {
      $("out-wot-eval").textContent = "Enter a 66-hex compressed Identity Pubkey first.";
      return;
    }
    $("out-wot-eval").textContent = "Evaluating local 2-hop Web of Trust score…";
    const res = await api("POST", "/api/v1/commerce/wot/evaluate", { pubkey, role });
    $("out-wot-eval").textContent = pretty(res.data);
  });

  $("btn-wot-export").addEventListener("click", async () => {
    const pubkey = $("wot-eval-pubkey").value.trim();
    const role = $("wot-eval-role").value || "seller";
    if (!pubkey) {
      $("out-wot-eval").textContent = "Enter a 66-hex compressed Identity Pubkey first.";
      return;
    }
    $("out-wot-eval").textContent = "Exporting portable Passport Bundle…";
    const res = await api("POST", "/api/v1/commerce/wot/export-passport", { pubkey, role });
    $("out-wot-eval").textContent = pretty(res.data);
  });

  $("btn-wot-summary").addEventListener("click", async () => {
    $("out-wot-eval").textContent = "Loading local WOT summary…";
    const res = await api("GET", "/api/v1/commerce/wot/summary");
    $("out-wot-eval").textContent = pretty(res.data);
  });

  $("btn-wot-seed-add").addEventListener("click", async () => {
    const pubkey = $("wot-seed-pubkey").value.trim();
    const wRaw = $("wot-seed-weight").value.trim();
    const weight = wRaw === "" ? NaN : Number(wRaw);
    if (!pubkey) {
      $("out-wot-eval").textContent = "Enter a 66-hex trusted seed pubkey first.";
      return;
    }
    if (!Number.isInteger(weight) || weight < 1 || weight > 100) {
      $("out-wot-eval").textContent = "Seed weight must be an integer in 1..=100.";
      return;
    }
    const res = await api("POST", "/api/v1/commerce/wot/seed", { pubkey, weight });
    $("out-wot-eval").textContent = pretty(res.data);
  });

  $("btn-wot-seed-rm").addEventListener("click", async () => {
    const pubkey = $("wot-seed-pubkey").value.trim();
    if (!pubkey) {
      $("out-wot-eval").textContent = "Enter a 66-hex seed pubkey to remove.";
      return;
    }
    const res = await api("POST", "/api/v1/commerce/wot/seed", { pubkey, remove: true });
    $("out-wot-eval").textContent = pretty(res.data);
  });

  $("btn-wot-ingest").addEventListener("click", async () => {
    const raw = $("wot-ingest-json").value.trim();
    if (!raw) {
      $("out-wot-ingest").textContent = "Paste a signed WOT JSON artifact first.";
      return;
    }
    let obj;
    try {
      obj = JSON.parse(raw);
    } catch (_) {
      $("out-wot-ingest").textContent = "Invalid JSON syntax.";
      return;
    }
    if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
      $("out-wot-ingest").textContent = "WOT artifact must be a JSON object.";
      return;
    }
    $("out-wot-ingest").textContent = "Verifying cryptographic signature & importing…";
    const res = await api("POST", "/api/v1/commerce/wot/ingest", obj);
    $("out-wot-ingest").textContent = pretty(res.data);
  });

  $("btn-wot-mirrors").addEventListener("click", async () => {
    $("out-wot-mirrors").textContent = "Loading configured WOT mirrors & persisted cursors…";
    const res = await api("GET", "/api/v1/commerce/wot/mirrors");
    $("out-wot-mirrors").textContent = pretty(res.data);
  });

  $("btn-wot-mirror-sync").addEventListener("click", async () => {
    const btn = $("btn-wot-mirror-sync");
    const rawMin = $("wot-mirror-min").value.trim();
    const minMirrors = rawMin === "" ? 1 : Number(rawMin);
    if (!Number.isInteger(minMirrors) || minMirrors < 1 || minMirrors > 64) {
      $("out-wot-mirrors").textContent = "Min Healthy Mirrors must be an integer in 1..=64.";
      return;
    }
    btn.disabled = true;
    $("out-wot-mirrors").textContent = "Syncing incremental WOT feeds across configured mirrors…";
    try {
      const res = await api("POST", "/api/v1/commerce/wot/mirror-sync", {
        min_mirrors: minMirrors,
      });
      $("out-wot-mirrors").textContent = pretty(res.data);
    } finally {
      btn.disabled = false;
    }
  });

  // Transparent Public L1 Fallback (Opt-In)
  $("btn-cm-status").addEventListener("click", async () => {
    $("out-cm-status").textContent = "Querying local sponsor relay…";
    const res = await api("GET", "/api/v1/commerce/status");
    $("out-cm-status").textContent = pretty(res.data);
  });
  $("btn-cm-quote").addEventListener("click", async () => {
    const spRaw = ($("cm-sell-prop").value || "").trim();
    const bpRaw = ($("cm-buy-prop").value || "").trim();
    const amtRaw = ($("cm-sell-amt").value || "").trim();
    const sp = spRaw === "" ? 3 : Number(spRaw);
    const bp = bpRaw === "" ? 1 : Number(bpRaw);
    if (!Number.isInteger(sp) || sp < 1 || sp > 4294967295 || !Number.isInteger(bp) || bp < 1 || bp > 4294967295) {
      $("out-cm-quote").textContent = "Property IDs must be integers between 1 and 4294967295.";
      return;
    }
    const amtStr = amtRaw === "" ? "100000000" : amtRaw;
    if (!/^\d+$/.test(amtStr) || BigInt(amtStr) <= 0n || BigInt(amtStr) > 9223372036854775807n) {
      $("out-cm-quote").textContent = "Sell amount must be a positive integer in base units (<= 9223372036854775807).";
      return;
    }
    $("out-cm-quote").textContent = "Simulating 128-bit MetaDEx quote…";
    const res = await api(
      "GET",
      "/api/v1/commerce/quote?sell_property=" +
        encodeURIComponent(String(sp)) +
        "&buy_property=" +
        encodeURIComponent(String(bp)) +
        "&sell_amount=" +
        encodeURIComponent(amtStr)
    );
    $("out-cm-quote").textContent = pretty(res.data);
  });
  $("btn-cm-bond").addEventListener("click", async () => {
    const addr = $("cm-bond-addr").value.trim();
    const capRaw = $("cm-bond-cap").value.trim();
    const capPct = capRaw === "" ? 25 : Number(capRaw);
    if (!addr) {
      $("out-cm-bond").textContent = "Enter an operator Bitcoin address first.";
      return;
    }
    if (!Number.isInteger(capPct) || capPct < 1 || capPct > 100) {
      $("out-cm-bond").textContent = "Max Trade Ratio (%) must be an integer between 1 and 100.";
      return;
    }
    $("out-cm-bond").textContent = "Checking live on-chain MSC (#1) operator bond…";
    const res = await api(
      "GET",
      "/api/v1/commerce/operator-bond?address=" +
        encodeURIComponent(addr) +
        "&capacity_bps=" +
        encodeURIComponent(String(capPct * 100))
    );
    $("out-cm-bond").textContent = pretty(res.data);
  });
  $("btn-cm-bal").addEventListener("click", async () => {
    const addr = $("cm-bal-addr").value.trim();
    const propRaw = $("cm-bal-prop").value.trim();
    const propId = propRaw === "" ? 1 : Number(propRaw);
    if (!addr) {
      $("out-cm-bal").textContent = "Enter a Bitcoin address first.";
      return;
    }
    if (!Number.isInteger(propId) || propId < 1 || propId > 4294967295) {
      $("out-cm-bal").textContent = "Property ID must be an integer between 1 and 4294967295.";
      return;
    }
    $("out-cm-bal").textContent = "Querying live on-chain balance…";
    const res = await api(
      "GET",
      "/api/v1/commerce/balance?address=" +
        encodeURIComponent(addr) +
        "&property=" +
        encodeURIComponent(String(propId))
    );
    $("out-cm-bal").textContent = pretty(res.data);
  });

  // Shielded Wallet Backup, Recovery & Persistence Banner
  async function refreshShieldedStatus() {
    const banner = $("sh-backup-banner");
    if (!banner) return;
    const res = await api("GET", "/api/v1/shielded/status");
    if (!res.ok || !res.data || typeof res.data.persistent !== "boolean") {
      banner.className = "compliance-box";
      banner.textContent = "Shielded wallet daemon offline or not connected — start mastercoin-desktop --managed or configure --shielded-token.";
      return;
    }
    const fp = res.data.seed_fingerprint || "unknown";
    if (res.data.persistent) {
      banner.className = "compliance-box ok";
      banner.textContent =
        "Encrypted Shielded Wallet active on disk (" +
        (res.data.wallet_file || ".mcw") +
        ") · Seed fingerprint: " +
        fp +
        " · Keep an offline .mcw backup copy too.";
    } else {
      banner.className = "compliance-box warn";
      banner.textContent =
        "WARNING — EPHEMERAL Shielded Wallet (in-memory only, fingerprint " +
        fp +
        "): restarting mastercoin-desktop will wipe these keys unless you download an Encrypted Backup (.mcw) or save your Recovery Code below, or start with --shielded-wallet-file.";
    }
  }

  function base64ToUint8Array(b64) {
    const bin = window.atob(b64);
    const arr = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
    return arr;
  }

  function arrayBufferToBase64(buf) {
    const bytes = new Uint8Array(buf);
    let binary = "";
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
    }
    return window.btoa(binary);
  }

  if ($("btn-sh-backup-mcw")) {
    $("btn-sh-backup-mcw").addEventListener("click", async () => {
      const p1 = $("sh-bak-pass").value;
      const p2 = $("sh-bak-pass2").value;
      if (p1.length < 8) {
        $("out-sh-backup").textContent = "Backup passphrase must be at least 8 characters.";
        return;
      }
      if (p1 !== p2) {
        $("out-sh-backup").textContent = "Passphrases do not match.";
        return;
      }
      $("out-sh-backup").textContent = "Encrypting MCW1 backup (100,000-round SHA3-256 KDF)…";
      const res = await api("POST", "/api/v1/shielded/backup", {
        passphrase: p1,
        confirm: true,
      });
      $("sh-bak-pass").value = "";
      $("sh-bak-pass2").value = "";
      if (!res.ok || !res.data || !res.data.mcw_base64) {
        $("out-sh-backup").textContent = pretty(res.data);
        return;
      }
      const bytes = base64ToUint8Array(res.data.mcw_base64);
      const blob = new Blob([bytes], { type: "application/octet-stream" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = res.data.filename || "mastercoin-shielded-backup.mcw";
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      setTimeout(() => URL.revokeObjectURL(url), 5000);
      $("out-sh-backup").textContent =
        "Downloaded encrypted backup: " +
        a.download +
        "\nSize: " +
        res.data.bytes +
        " bytes\nSeed Fingerprint: " +
        res.data.seed_fingerprint +
        "\nSHA-256: " +
        res.data.sha256 +
        "\nStore this .mcw file and remember your passphrase offline.";
    });
  }

  if ($("btn-sh-export-seed")) {
    $("btn-sh-export-seed").addEventListener("click", async () => {
      if (!$("sh-reveal-ack").checked) {
        $("out-sh-backup").textContent = "Check the 'I am alone' confirmation box before revealing your recovery secret.";
        return;
      }
      if (!window.confirm("Reveal your private Shielded Recovery Code (mscseed1...)? Anyone who sees it can spend all shielded funds.")) {
        return;
      }
      const res = await api("POST", "/api/v1/shielded/export-seed", {
        confirm_reveal_secret: true,
      });
      if (!res.ok || !res.data || !res.data.recovery_code) {
        $("out-sh-backup").textContent = pretty(res.data);
        return;
      }
      revealedRecoveryCode = res.data.recovery_code;
      $("btn-sh-copy-seed").style.display = "";
      $("btn-sh-hide-seed").style.display = "";
      $("out-sh-backup").textContent =
        "KEEP OFFLINE — PRIVATE SHIELDED RECOVERY SECRET\n\n" +
        "Checksummed Recovery Code (preferred):\n" +
        res.data.recovery_code +
        "\n\nRaw 256-bit Hex Seed:\n" +
        res.data.seed_hex +
        "\n\nSeed Fingerprint: " +
        res.data.seed_fingerprint;
    });
  }

  if ($("btn-sh-copy-seed")) {
    $("btn-sh-copy-seed").addEventListener("click", async () => {
      if (!revealedRecoveryCode) return;
      try {
        await copySecretWithAutoClear(revealedRecoveryCode);
        $("out-sh-backup").textContent += "\n\n[Copied mscseed1... recovery code to clipboard — will auto-clear in 60 seconds]";
      } catch (_) {}
    });
  }

  if ($("btn-sh-hide-seed")) {
    $("btn-sh-hide-seed").addEventListener("click", () => {
      revealedRecoveryCode = "";
      $("sh-reveal-ack").checked = false;
      $("btn-sh-copy-seed").style.display = "none";
      $("btn-sh-hide-seed").style.display = "none";
      $("out-sh-backup").textContent = "Recovery secret cleared from display.";
    });
  }

  if ($("btn-sh-restore")) {
    $("btn-sh-restore").addEventListener("click", async () => {
      if (!$("sh-restore-ack").checked) {
        $("out-sh-restore").textContent = "Check 'Confirm overwrite' before restoring shielded wallet keys.";
        return;
      }
      const fileInput = $("sh-restore-file");
      const file = fileInput && fileInput.files && fileInput.files[0];
      const pass = $("sh-restore-pass").value;
      const code = $("sh-restore-code").value.trim();

      let payload = { confirm_overwrite: true };
      if (file && code) {
        $("out-sh-restore").textContent = "Choose EITHER a .mcw file OR a mscseed1... recovery code, not both.";
        return;
      }
      if (file) {
        if (!pass) {
          $("out-sh-restore").textContent = "Enter the passphrase that encrypted this .mcw file.";
          return;
        }
        if (file.size > 65536) {
          $("out-sh-restore").textContent = "Backup file is too large (max 64 KB).";
          return;
        }
        const buf = await file.arrayBuffer();
        payload.mcw_base64 = arrayBufferToBase64(buf);
        payload.passphrase = pass;
      } else if (code) {
        if (code.toLowerCase().startsWith("mscseed1")) {
          payload.recovery_code = code;
        } else {
          payload.seed_hex = code;
        }
      } else {
        $("out-sh-restore").textContent = "Select a .mcw backup file or paste a mscseed1... recovery code first.";
        return;
      }

      $("out-sh-restore").textContent = "Decrypting and restoring shielded wallet keys…";
      const res = await api("POST", "/api/v1/shielded/restore", payload);
      $("sh-restore-pass").value = "";
      $("sh-restore-code").value = "";
      $("sh-restore-ack").checked = false;
      if (fileInput) fileInput.value = "";
      if (!res.ok) {
        $("out-sh-restore").textContent = pretty(res.data);
        return;
      }
      $("out-sh-restore").textContent =
        "Restored shielded wallet!\nSeed Fingerprint: " +
        (res.data.seed_fingerprint || "") +
        "\nAddress: " +
        (res.data.address || "") +
        "\nSyncing pool now…";
      await refreshShieldedStatus();
      await refreshShielded();
      await api("POST", "/api/v1/shielded/sync", {});
    });
  }

  if ($("btn-qsb-backup")) {
    $("btn-qsb-backup").addEventListener("click", async () => {
      const dest = $("qsb-backup-dest").value.trim();
      if (!dest) {
        $("out-qsb-live").textContent = "Enter an absolute destination file path (e.g. /Users/you/qsb-wallet-backup.dat).";
        return;
      }
      if (!window.confirm("Write a backup copy of your L1 / QSB wallet.dat to:\n" + dest + "?")) {
        return;
      }
      $("out-qsb-live").textContent = "Backing up L1 / QSB wallet.dat via local RPC…";
      const res = await api("POST", "/api/v1/qsb/backup", {
        destination: dest,
        confirm: true,
      });
      $("out-qsb-live").textContent = pretty(res.data);
    });
  }

  // ---- Hardware Wallets (Trezor, Ledger, Coldcard, BitBox02, Jade, SeedSigner, Keystone, Passport)
  let lastBuiltPsbt = "";

  async function scanHardwareDevices() {
    const statusEl = $("hw-scan-status");
    const badge = $("hw-hwi-badge");
    const list = $("hw-devices-list");
    if (statusEl) statusEl.textContent = "Scanning USB ports for hardware wallets…";
    const res = await api("GET", "/api/v1/hw/devices");
    if (!res.ok || !res.data) {
      if (statusEl) statusEl.textContent = "Could not query hardware wallet bridge.";
      return;
    }
    const d = res.data;
    if (badge) {
      badge.textContent = d.hwi_available ? "HWI USB: Ready" : "HWI USB: Not Installed (Air-Gapped PSBT Ready)";
      badge.className = "badge " + (d.hwi_available ? "emerald" : "amber");
    }
    if (list) list.textContent = "";
    const devs = Array.isArray(d.devices) ? d.devices : [];
    if (!d.hwi_available) {
      if (statusEl) statusEl.textContent = "Install Bitcoin Core HWI (pipx install hwi) for 1-click USB Trezor/Ledger/Coldcard/BitBox02/Jade signing — or use Air-Gapped PSBT below right now.";
      return;
    }
    if (devs.length === 0) {
      if (statusEl) statusEl.textContent = "No USB hardware wallets detected. Plug in and unlock your Trezor, Ledger, Coldcard, BitBox02, or Jade, then click Scan again.";
      return;
    }
    if (statusEl) statusEl.textContent = "Found " + devs.length + " connected hardware wallet(s).";
    devs.forEach((dev) => {
      const card = document.createElement("div");
      card.className = "contact-item";
      const head = document.createElement("div");
      head.className = "contact-head";
      const title = document.createElement("strong");
      title.textContent = (dev.model || dev.type || "Hardware Wallet") + (dev.fingerprint ? " (" + dev.fingerprint + ")" : "");
      const tag = document.createElement("span");
      tag.className = "badge emerald";
      tag.textContent = String(dev.type || "usb").toUpperCase();
      head.appendChild(title);
      head.appendChild(tag);
      card.appendChild(head);

      const row = document.createElement("div");
      row.className = "row";
      const btnDesc = document.createElement("button");
      btnDesc.className = "btn secondary";
      btnDesc.type = "button";
      btnDesc.textContent = "Import Watch-Only";
      btnDesc.addEventListener("click", async () => {
        if (!dev.type || !dev.fingerprint) {
          showToast("Unlock device on-screen first to read fingerprint");
          return;
        }
        const r = await api("POST", "/api/v1/hw/descriptors", { device_type: dev.type, fingerprint: dev.fingerprint });
        if (!r.ok || !r.data) { showToast("Could not read descriptors from device"); return; }
        const descObj = r.data.descriptors || {};
        const firstDesc = (Array.isArray(descObj.receive) && descObj.receive[0]) ? descObj.receive[0] : JSON.stringify(descObj);
        if ($("hw-wo-label")) $("hw-wo-label").value = dev.model || dev.type;
        if ($("hw-wo-kind")) $("hw-wo-kind").value = dev.type;
        if ($("hw-wo-fp")) $("hw-wo-fp").value = dev.fingerprint;
        if ($("hw-wo-desc")) $("hw-wo-desc").value = firstDesc;
        showToast("Loaded descriptor from " + (dev.model || dev.type));
      });
      const btnSign = document.createElement("button");
      btnSign.className = "btn";
      btnSign.type = "button";
      btnSign.textContent = "Sign Loaded PSBT";
      btnSign.addEventListener("click", async () => {
        const psbt = ($("hw-psbt-input") && $("hw-psbt-input").value.trim()) || lastBuiltPsbt;
        if (!psbt) { showToast("Build or paste a PSBT first"); return; }
        if (!dev.type || !dev.fingerprint) { showToast("Unlock device first"); return; }
        const r = await api("POST", "/api/v1/hw/sign-psbt", { device_type: dev.type, fingerprint: dev.fingerprint, psbt });
        if (!r.ok || !r.data) {
          showToast((r.data && r.data.error) ? r.data.error : "Hardware signing failed");
          return;
        }
        const signed = (r.data.result && r.data.result.psbt) ? r.data.result.psbt : "";
        if (signed && $("hw-psbt-input")) $("hw-psbt-input").value = signed;
        showToast("PSBT signed by " + (dev.model || dev.type));
        await inspectLoadedPsbt();
      });
      row.appendChild(btnDesc);
      row.appendChild(btnSign);
      card.appendChild(row);
      if (list) list.appendChild(card);
    });
  }

  async function refreshWatchOnlyWallets() {
    const res = await api("GET", "/api/v1/hw/watch-only");
    const list = $("hw-wo-list");
    if (!list || !res.ok || !res.data) return;
    list.textContent = "";
    const wallets = Array.isArray(res.data.wallets) ? res.data.wallets : [];
    wallets.forEach((w) => {
      const card = document.createElement("div");
      card.className = "contact-item";
      const head = document.createElement("div");
      head.className = "contact-head";
      const title = document.createElement("strong");
      title.textContent = w.label + (w.fingerprint ? " [" + w.fingerprint + "]" : "");
      const meta = document.createElement("span");
      meta.className = "badge cyan";
      meta.textContent = w.signer_kind.toUpperCase() + " · " + w.network;
      head.appendChild(title);
      head.appendChild(meta);
      card.appendChild(head);

      const desc = document.createElement("div");
      desc.className = "mono muted";
      desc.style.wordBreak = "break-all";
      desc.textContent = w.descriptor;
      card.appendChild(desc);

      const rmBtn = document.createElement("button");
      rmBtn.className = "btn secondary btn-compact";
      rmBtn.type = "button";
      rmBtn.textContent = "Remove";
      rmBtn.addEventListener("click", async () => {
        await api("POST", "/api/v1/hw/watch-only/delete", { id: w.id });
        refreshWatchOnlyWallets();
      });
      card.appendChild(rmBtn);
      list.appendChild(card);
    });
  }

  async function inspectLoadedPsbt() {
    const psbt = $("hw-psbt-input") ? $("hw-psbt-input").value.trim() : "";
    if (!psbt) {
      if ($("out-hw-psbt-inspect")) $("out-hw-psbt-inspect").textContent = "Paste a base64 PSBT or choose a .psbt file first.";
      return;
    }
    const res = await api("POST", "/api/v1/hw/psbt/inspect", { psbt });
    if (!res.ok) {
      if ($("out-hw-psbt-inspect")) $("out-hw-psbt-inspect").textContent = (res.data && res.data.error) ? res.data.error : pretty(res.data);
      return;
    }
    const d = res.data;
    const summary =
      "PSBT Verified · txid " + d.txid + "\n" +
      d.omni_summary + "\n" +
      "Signatures: " + d.signed_inputs + "/" + d.total_inputs + (d.is_fully_signed ? " (FULLY SIGNED)" : " (UNSIGNED / PARTIAL)") +
      " · Outputs: " + d.output_count + " (recipient vout #" + d.recipient_vout + ")";
    showTechnical("out-hw-psbt-inspect", summary, d);
  }

  if ($("btn-hw-scan")) $("btn-hw-scan").addEventListener("click", scanHardwareDevices);
  if ($("btn-hw-wo-save")) {
    $("btn-hw-wo-save").addEventListener("click", async () => {
      const payload = {
        label: $("hw-wo-label").value.trim(),
        signer_kind: $("hw-wo-kind").value,
        fingerprint: $("hw-wo-fp").value.trim(),
        descriptor: $("hw-wo-desc").value.trim(),
      };
      const res = await api("POST", "/api/v1/hw/watch-only", payload);
      if (!res.ok) {
        $("hw-wo-status").textContent = (res.data && res.data.error) ? res.data.error : "Could not save watch-only wallet.";
        return;
      }
      $("hw-wo-label").value = "";
      $("hw-wo-fp").value = "";
      $("hw-wo-desc").value = "";
      $("hw-wo-status").textContent = "Watch-only wallet saved (zero private keys stored).";
      showToast("Watch-only wallet added");
      refreshWatchOnlyWallets();
    });
  }
  if ($("btn-hw-psbt-build")) {
    $("btn-hw-psbt-build").addEventListener("click", async () => {
      const payload = {
        input_txid: $("hw-psbt-txid").value.trim(),
        input_vout: parseInt($("hw-psbt-vout").value, 10) || 0,
        input_value_sats: parseInt($("hw-psbt-inval").value, 10) || 0,
        input_address: $("hw-psbt-inaddr").value.trim(),
        recipient_address: $("hw-psbt-recip").value.trim(),
        change_address: $("hw-psbt-change").value.trim(),
        property_id: parseInt($("hw-psbt-prop").value, 10) || 1,
        amount_atomic: parseInt($("hw-psbt-amt").value, 10) || 0,
        fee_sats: parseInt($("hw-psbt-fee").value, 10) || 1000,
      };
      const res = await api("POST", "/api/v1/hw/psbt/build", payload);
      if (!res.ok || !res.data || !res.data.psbt_base64) {
        $("out-hw-psbt-build").textContent = (res.data && res.data.error) ? res.data.error : pretty(res.data);
        return;
      }
      lastBuiltPsbt = res.data.psbt_base64;
      if ($("hw-psbt-input")) $("hw-psbt-input").value = lastBuiltPsbt;
      if ($("btn-hw-psbt-copy")) $("btn-hw-psbt-copy").style.display = "";
      if ($("btn-hw-psbt-download")) $("btn-hw-psbt-download").style.display = "";
      if ($("hw-psbt-qr")) renderQrSvg($("hw-psbt-qr"), lastBuiltPsbt, 210);
      showTechnical(
        "out-hw-psbt-build",
        "Unsigned BIP-174 Mastercoin Class C PSBT ready (recipient at highest vout #" + res.data.recipient_vout + ", fee " + res.data.fee_sats + " sats).",
        res.data
      );
      showToast("Unsigned PSBT built");
    });
  }
  if ($("btn-hw-psbt-copy")) {
    $("btn-hw-psbt-copy").addEventListener("click", async () => {
      if (!lastBuiltPsbt) return;
      try { await navigator.clipboard.writeText(lastBuiltPsbt); showToast("Base64 PSBT copied"); } catch (_) {}
    });
  }
  if ($("btn-hw-psbt-download")) {
    $("btn-hw-psbt-download").addEventListener("click", () => {
      if (!lastBuiltPsbt) return;
      const raw = window.atob(lastBuiltPsbt);
      const bytes = new Uint8Array(raw.length);
      for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
      const blob = new Blob([bytes], { type: "application/octet-stream" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = "mastercoin-unsigned.psbt";
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(a.href);
      showToast("Downloaded mastercoin-unsigned.psbt");
    });
  }
  if ($("hw-psbt-file")) {
    $("hw-psbt-file").addEventListener("change", async () => {
      const f = $("hw-psbt-file").files && $("hw-psbt-file").files[0];
      if (!f) return;
      if (f.size > 65536) { $("out-hw-psbt-inspect").textContent = "PSBT file exceeds 64 KiB cap."; return; }
      const buf = await f.arrayBuffer();
      $("hw-psbt-input").value = arrayBufferToBase64(buf);
      await inspectLoadedPsbt();
    });
  }
  if ($("btn-hw-psbt-inspect")) $("btn-hw-psbt-inspect").addEventListener("click", inspectLoadedPsbt);

  // Easy Private Exchange live quote preview (loopback-only, safe textContent rendering)
  async function refreshEasyExchange() {
    if (!$("ex-from-select") || !$("ex-dest")) return;
    const parts = ($("ex-from-select").value || "mastercoin-shielded|sUSDT").split("|");
    const payload = {
      from_rail: parts[0] || "mastercoin-shielded",
      from_asset: parts[1] || "sUSDT",
      amount_atomic: ($("ex-amount").value || "100000000").trim(),
      destination_input: ($("ex-dest").value || "").trim(),
      preset: $("ex-preset").value || "lowest_cost_private",
      user_has_zero_native_gas: !!($("ex-gasless") && $("ex-gasless").checked),
      l1_fee_rate_sat_vb: Number($("ex-fee-rate").value) || 10,
      batch_participants: Number($("ex-batch-size").value) || 256,
    };
    const res = await api("POST", "/api/v1/exchange/quote", payload);
    const warnBox = $("ex-warnings-box");
    const stepsEl = $("ex-steps-list");
    if (!res.ok || !res.data || !res.data.ok) {
      const msg = (res.data && res.data.error) ? res.data.error : "Unable to quote this route.";
      $("ex-headline").textContent = msg;
      $("ex-privacy-detail").textContent = "";
      $("ex-est-fee").textContent = "—";
      $("ex-savings").textContent = "—";
      $("ex-eta").textContent = "—";
      if (warnBox) { warnBox.style.display = "block"; warnBox.textContent = msg; }
      if (stepsEl) { stepsEl.textContent = ""; }
      return;
    }
    const q = res.data;
    $("ex-headline").textContent = q.headline;
    $("ex-privacy-detail").textContent = q.privacy_explanation;
    $("ex-badge-fee").textContent = (q.protocol_fee_bps / 100) + "% Protocol Fee";
    $("ex-badge-privacy").textContent = q.privacy_badge;
    $("ex-badge-gasless").textContent = q.gasless_enabled ? "Gasless Auto-Sponsor" : "Native Gas";
    $("ex-badge-watchtower").textContent = q.watchtower_protected ? "Watchtower Protected" : "Manual Recovery";
    $("ex-est-fee").textContent = q.estimated_network_fee_sats + " sat";
    $("ex-savings").textContent = q.savings_pct + "% (" + q.savings_sats + " sat saved)";
    $("ex-eta").textContent = q.estimated_eta_label;
    if (warnBox) {
      if (Array.isArray(q.warnings) && q.warnings.length > 0) {
        warnBox.style.display = "block";
        warnBox.textContent = q.warnings.join(" • ");
      } else {
        warnBox.style.display = "none";
        warnBox.textContent = "";
      }
    }
    if (stepsEl) {
      stepsEl.textContent = "";
      if (Array.isArray(q.steps)) {
        q.steps.forEach((s) => {
          const li = document.createElement("li");
          li.textContent = s;
          stepsEl.appendChild(li);
        });
      }
    }
  }
  if ($("btn-ex-quote")) $("btn-ex-quote").addEventListener("click", refreshEasyExchange);
  ["ex-from-select", "ex-preset", "ex-gasless", "ex-fee-rate", "ex-batch-size"].forEach((id) => {
    if ($(id)) $(id).addEventListener("change", refreshEasyExchange);
  });

  // Zero-Fee STARK Batcher + Settle to Bitcoin Now + MCPM2 TxViewKey UI wiring
  async function refreshBatcherStatus() {
    const badge = $("batcher-status-badge");
    if (!badge) return;
    const res = await api("GET", "/api/v1/batcher/status");
    if (!res.ok || !res.data || !res.data.ok) {
      badge.textContent = "Batcher: offline";
      return;
    }
    const d = res.data;
    badge.textContent =
      "Pending " + d.pending_count + "/" + d.target_batch_size +
      " · Settled " + d.settled_batches +
      " · Pot " + d.sponsor_pot_sats + " sat · PoW " + d.pow_difficulty_bits + "b";
  }

  if ($("btn-batcher-refresh")) {
    $("btn-batcher-refresh").addEventListener("click", refreshBatcherStatus);
  }
  if ($("btn-batcher-submit")) {
    $("btn-batcher-submit").addEventListener("click", async () => {
      const out = $("out-batcher");
      const wire_hex = ($("batcher-wire-hex").value || "").trim();
      const sender_tag = ($("batcher-sender-tag").value || "desktop-wallet").trim();
      const funding_deposit_id_hex = ($("batcher-funding-id").value || "").trim();
      if (!wire_hex) {
        out.textContent = "Enter wire_hex for a Plonky3 PrivateTransfer first.";
        return;
      }
      out.textContent = "Solving micro-PoW & submitting zero-fee transfer (0 satoshis)...";
      const payload = { wire_hex, sender_tag };
      if (funding_deposit_id_hex) payload.funding_deposit_id_hex = funding_deposit_id_hex;
      const res = await api("POST", "/api/v1/batcher/submit-zero-fee", payload);
      out.textContent = pretty(res.data);
      if (res.ok && res.data && res.data.transfer_digest && $("batcher-last-digest")) {
        $("batcher-last-digest").value = res.data.transfer_digest;
      }
      refreshBatcherStatus();
    });
  }
  if ($("btn-batcher-receipt")) {
    $("btn-batcher-receipt").addEventListener("click", async () => {
      const digest = ($("batcher-last-digest").value || "").trim();
      if (!digest) {
        $("out-batcher").textContent = "Enter a 64-hex transfer digest first.";
        return;
      }
      const res = await api("GET", "/api/v1/batcher/receipt/" + encodeURIComponent(digest));
      $("out-batcher").textContent = pretty(res.data);
    });
  }
  if ($("btn-batcher-escape")) {
    $("btn-batcher-escape").addEventListener("click", async () => {
      const digest = ($("batcher-last-digest").value || "").trim();
      if (!digest) {
        $("out-batcher").textContent = "Enter a 64-hex transfer digest first.";
        return;
      }
      const res = await api("GET", "/api/v1/batcher/escape/" + encodeURIComponent(digest));
      $("out-batcher").textContent = pretty(res.data);
    });
  }
  if ($("btn-batcher-settle-now")) {
    $("btn-batcher-settle-now").addEventListener("click", async () => {
      const out = $("out-batcher");
      const sponsor_txid = ($("batcher-sponsor-txid").value || "").trim();
      const sponsor_vout = Number($("batcher-sponsor-vout").value) || 0;
      const sponsor_value_sats = Number($("batcher-sponsor-value").value) || 0;
      const fee_sats = Number($("batcher-fee-sats").value) || 500;
      const sponsor_change_spk_hex = ($("batcher-change-spk").value || "").trim();
      out.textContent = "Aggregating STARK batch & anchoring to Bitcoin L1...";
      const res = await api("POST", "/api/v1/batcher/settle-now", {
        sponsor_txid,
        sponsor_vout,
        sponsor_value_sats,
        fee_sats,
        sponsor_change_spk_hex,
      });
      out.textContent = pretty(res.data);
      refreshBatcherStatus();
    });
  }
  if ($("btn-mcpm2-seal")) {
    $("btn-mcpm2-seal").addEventListener("click", async () => {
      const res = await api("POST", "/api/v1/batcher/envelope/seal", {
        recipient_vpk_hex: ($("mcpm2-vpk").value || "").trim(),
        recipient_pk_hash_hex: ($("mcpm2-pk-hash").value || "").trim(),
        asset: Number($("mcpm2-asset").value) || 1,
        amount: Number($("mcpm2-amount").value) || 0,
        salt_hex: ($("mcpm2-salt").value || "").trim(),
      });
      $("out-mcpm2").textContent = pretty(res.data);
      if (res.ok && res.data && res.data.ok) {
        $("mcpm2-env-hex").value = res.data.envelope_hex || "";
        $("mcpm2-cm-hex").value = res.data.commitment_hex || "";
        $("mcpm2-tvk-hex").value = res.data.tvk_hex || "";
      }
    });
  }
  if ($("btn-mcpm2-verify-tvk")) {
    $("btn-mcpm2-verify-tvk").addEventListener("click", async () => {
      const res = await api("POST", "/api/v1/batcher/envelope/verify-tvk", {
        envelope_hex: ($("mcpm2-env-hex").value || "").trim(),
        tvk_hex: ($("mcpm2-tvk-hex").value || "").trim(),
        commitment_hex: ($("mcpm2-cm-hex").value || "").trim(),
        recipient_pk_hash_hex: ($("mcpm2-pk-hash").value || "").trim(),
      });
      $("out-mcpm2").textContent = pretty(res.data);
    });
  }

  // ---- Adaptive Dark / Light Theme + Balance Privacy Mask (pure UI prefs, zero secrets)
  function applyTheme(theme) {
    const t = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", t);
    try {
      window.localStorage.setItem("mastercoin-desktop-theme", t);
    } catch (_) {}
    const btn = $("btn-theme-toggle");
    if (btn) btn.textContent = t === "light" ? "Dark Mode" : "Light Mode";
  }
  function initTheme() {
    let saved = "";
    try {
      saved = window.localStorage.getItem("mastercoin-desktop-theme") || "";
    } catch (_) {}
    if (saved === "light" || saved === "dark") {
      applyTheme(saved);
    } else if (window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches) {
      applyTheme("light");
    } else {
      applyTheme("dark");
    }
  }
  if ($("btn-theme-toggle")) {
    $("btn-theme-toggle").addEventListener("click", () => {
      const cur = document.documentElement.getAttribute("data-theme") || "dark";
      applyTheme(cur === "light" ? "dark" : "light");
    });
  }
  initTheme();

  function applyPrivacyMask(masked) {
    document.body.classList.toggle("privacy-masked", !!masked);
    try {
      window.localStorage.setItem("mastercoin-desktop-privacy-mask", masked ? "1" : "0");
    } catch (_) {}
    const btn = $("btn-privacy-mask");
    if (btn) {
      btn.textContent = masked ? "Show Balances" : "Hide Balances";
      btn.classList.toggle("active", !!masked);
    }
  }
  function isPrivacyMasked() {
    return document.body.classList.contains("privacy-masked");
  }
  try {
    applyPrivacyMask(window.localStorage.getItem("mastercoin-desktop-privacy-mask") === "1");
  } catch (_) {}
  if ($("btn-privacy-mask")) {
    $("btn-privacy-mask").addEventListener("click", () => applyPrivacyMask(!isPrivacyMasked()));
  }

  // ---- Native Platform Badge & Incoming OS Payment URI Handler (Windows/Linux/macOS)
  async function refreshPlatformInfo() {
    const badge = $("platform-badge");
    const res = await api("GET", "/api/v1/platform");
    if (!res.ok || !res.data || !res.data.ok) return;
    const osMap = { windows: "Windows", linux: "Linux", macos: "macOS" };
    const osLabel = osMap[res.data.os] || String(res.data.os || "Desktop");
    const winTag = res.data.app_window_mode ? " · App Window" : "";
    if (badge) badge.textContent = osLabel + " Native" + winTag + " · Loopback";
  }

  async function applyIncomingPaymentUri(rawUri, sourceLabel) {
    const trimmed = String(rawUri || "").trim();
    if (!trimmed) return false;
    const low = trimmed.toLowerCase();
    if (low === "mastercoin://action/receive") {
      openReceiveModal();
      showToast("Opened Receive & QR from " + sourceLabel);
      return true;
    }
    if (low === "mastercoin://action/send") {
      switchView("send");
      showToast("Opened Send Studio from " + sourceLabel);
      return true;
    }
    const res = await api("POST", "/api/v1/uri/parse", { uri: trimmed });
    if (!res.ok || !res.data || !res.data.ok) {
      const msg = (res.data && res.data.error) ? res.data.error : "Invalid or unsafe payment URI";
      showToast("Rejected payment link: " + msg);
      if ($("quick-uri-status")) $("quick-uri-status").textContent = msg;
      return false;
    }
    const d = res.data;
    if (d.recipient_kind === "stark_private") {
      const msg = "Canonical unified StarkPrivate recipients are not supported by Hybrid-PQ Send Studio.";
      showToast("Rejected payment link: " + msg);
      if ($("quick-uri-status")) $("quick-uri-status").textContent = msg;
      return false;
    }
    if ($("send-dest") && d.recipient) {
      $("send-dest").value = d.recipient;
      updateSendRailBadge();
    }
    if ($("send-asset") && d.asset_id !== null && d.asset_id !== undefined) {
      $("send-asset").value = String(d.asset_id);
    }
    if ($("send-amount") && d.amount_atomic !== null && d.amount_atomic !== undefined) {
      $("send-amount").value = formatAtomicHuman(d.amount_atomic);
    }
    if ($("send-memo") && (d.memo || d.label)) {
      $("send-memo").value = d.memo || d.label;
    }
    switchView("send");
    refreshEstimate();
    showToast("Loaded verified payment link (" + sourceLabel + ") into Send Studio");
    return true;
  }

  async function consumePendingLaunchUri() {
    const res = await api("GET", "/api/v1/ui/pending-uri");
    if (res.ok && res.data && res.data.ok && res.data.uri) {
      await applyIncomingPaymentUri(res.data.uri, "OS link");
    }
  }

  function openUriModal() {
    const modal = $("uri-modal");
    if (!modal) return;
    modal.style.display = "flex";
    if ($("quick-uri-status")) $("quick-uri-status").textContent = "";
    if ($("quick-uri-input")) {
      $("quick-uri-input").value = "";
      $("quick-uri-input").focus();
    }
  }
  function closeUriModal() {
    const modal = $("uri-modal");
    if (modal) modal.style.display = "none";
  }
  if ($("btn-open-uri-modal")) $("btn-open-uri-modal").addEventListener("click", openUriModal);
  if ($("btn-quick-uri-close")) $("btn-quick-uri-close").addEventListener("click", closeUriModal);
  if ($("uri-modal")) $("uri-modal").addEventListener("click", (ev) => { if (ev.target === $("uri-modal")) closeUriModal(); });
  if ($("btn-quick-uri-apply")) {
    $("btn-quick-uri-apply").addEventListener("click", async () => {
      const ok = await applyIncomingPaymentUri($("quick-uri-input") ? $("quick-uri-input").value : "", "pasted URI");
      if (ok) closeUriModal();
    });
  }

  // ---- Keyboard Shortcuts Modal
  function openShortcutsModal() {
    const modal = $("shortcuts-modal");
    if (modal) modal.style.display = "flex";
  }
  function closeShortcutsModal() {
    const modal = $("shortcuts-modal");
    if (modal) modal.style.display = "none";
  }
  if ($("btn-shortcuts-help")) $("btn-shortcuts-help").addEventListener("click", openShortcutsModal);
  if ($("btn-shortcuts-close")) $("btn-shortcuts-close").addEventListener("click", closeShortcutsModal);
  if ($("shortcuts-modal")) $("shortcuts-modal").addEventListener("click", (ev) => { if (ev.target === $("shortcuts-modal")) closeShortcutsModal(); });

  // ---- Command Palette (Ctrl+K) — pure DOM rendering, zero raw HTML injection
  let cmdkActiveIdx = 0;
  let cmdkFiltered = [];
  function buildCommandItems() {
    return [
      { id: "v-home", title: "Go to Home", sub: "Balances, status & quick actions", hint: "Alt+1", run: () => switchView("overview") },
      { id: "v-send", title: "Go to Send Studio", sub: "Shielded PQ, QSB, Gasless & L1 send", hint: "Alt+2", run: () => switchView("send") },
      { id: "v-exchange", title: "Go to Easy Private Exchange", sub: "0% protocol fee cross-chain quotes", hint: "Alt+3", run: () => switchView("exchange") },
      { id: "v-hw", title: "Go to Hardware & Signers", sub: "Trezor, Ledger, Coldcard & PSBT", hint: "Alt+4", run: () => switchView("hardware") },
      { id: "v-contacts", title: "Go to Unified Contacts", sub: "L1, Shielded PQ & QSB address book", hint: "Alt+5", run: () => switchView("contacts") },
      { id: "a-receive", title: "Receive & Show QR Code", sub: "Static or Animated Scannable QR", hint: "Alt+R", run: () => openReceiveModal() },
      { id: "a-uri", title: "Open Payment Link (mastercoin://)", sub: "Verify & pre-fill Send Studio from URI", hint: "Alt+U", run: () => openUriModal() },
      { id: "a-backup", title: "Back Up Wallet", sub: "24-word recovery phrase & .mcw export", hint: "Vault", run: () => openBackupModal() },
      { id: "a-mask", title: isPrivacyMasked() ? "Show Balances" : "Hide Balances (Privacy Mask)", sub: "Blur portfolio balances on screen", hint: "Ctrl+H", run: () => applyPrivacyMask(!isPrivacyMasked()) },
      { id: "a-theme", title: "Toggle Dark / Light Theme", sub: "Adaptive Mastercoin Sapphire palette", hint: "Alt+T", run: () => applyTheme((document.documentElement.getAttribute("data-theme") || "dark") === "light" ? "dark" : "light") },
      { id: "a-mode", title: uiMode() === "advanced" ? "Switch to Simple Mode" : "Switch to Advanced Mode", sub: "Show or hide L1/Shielded/Commerce/QSB protocol tools", hint: "Mode", run: () => applyMode(uiMode() === "advanced" ? "simple" : "advanced") },
      { id: "a-lock", title: "Lock Wallet & Zeroize Keys", sub: "Lock local wallet and scrub secrets", hint: "Alt+L", run: () => { if ($("btn-wallet-lock")) $("btn-wallet-lock").click(); } },
      { id: "a-refresh", title: "Refresh Health & Balances", sub: "Re-poll local daemons and batcher", hint: "Sync", run: () => { if ($("btn-refresh-all")) $("btn-refresh-all").click(); } },
      { id: "a-keys", title: "Show Keyboard Shortcuts", sub: "View all desktop hotkeys", hint: "?", run: () => openShortcutsModal() },
    ];
  }
  function renderCommandList(query) {
    const list = $("cmdk-list");
    if (!list) return;
    const q = String(query || "").trim().toLowerCase();
    const all = buildCommandItems();
    cmdkFiltered = q ? all.filter((it) => (it.title + " " + it.sub + " " + it.hint).toLowerCase().includes(q)) : all;
    if (cmdkActiveIdx >= cmdkFiltered.length) cmdkActiveIdx = 0;
    while (list.firstChild) list.removeChild(list.firstChild);
    if (cmdkFiltered.length === 0) {
      const empty = document.createElement("div");
      empty.className = "muted";
      empty.style.padding = "12px";
      empty.textContent = "No matching commands.";
      list.appendChild(empty);
      return;
    }
    cmdkFiltered.forEach((it, idx) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "cmdk-item" + (idx === cmdkActiveIdx ? " active" : "");
      const left = document.createElement("div");
      const title = document.createElement("div");
      title.style.fontWeight = "600";
      title.textContent = it.title;
      const sub = document.createElement("div");
      sub.className = "cmdk-item-sub";
      sub.textContent = it.sub;
      left.appendChild(title);
      left.appendChild(sub);
      const hint = document.createElement("span");
      hint.className = "kbd";
      hint.textContent = it.hint;
      btn.appendChild(left);
      btn.appendChild(hint);
      btn.addEventListener("click", () => {
        closeCmdkModal();
        it.run();
      });
      list.appendChild(btn);
    });
  }
  function openCmdkModal() {
    const modal = $("cmdk-modal");
    if (!modal) return;
    cmdkActiveIdx = 0;
    modal.style.display = "flex";
    const inp = $("cmdk-input");
    if (inp) {
      inp.value = "";
      renderCommandList("");
      inp.focus();
    }
  }
  function closeCmdkModal() {
    const modal = $("cmdk-modal");
    if (modal) modal.style.display = "none";
  }
  if ($("btn-open-cmdk")) $("btn-open-cmdk").addEventListener("click", openCmdkModal);
  if ($("btn-cmdk-close")) $("btn-cmdk-close").addEventListener("click", closeCmdkModal);
  if ($("cmdk-modal")) $("cmdk-modal").addEventListener("click", (ev) => { if (ev.target === $("cmdk-modal")) closeCmdkModal(); });
  if ($("cmdk-input")) {
    $("cmdk-input").addEventListener("input", () => {
      cmdkActiveIdx = 0;
      renderCommandList($("cmdk-input").value);
    });
    $("cmdk-input").addEventListener("keydown", (ev) => {
      if (ev.key === "ArrowDown" && cmdkFiltered.length > 0) {
        ev.preventDefault();
        cmdkActiveIdx = (cmdkActiveIdx + 1) % cmdkFiltered.length;
        renderCommandList($("cmdk-input").value);
      } else if (ev.key === "ArrowUp" && cmdkFiltered.length > 0) {
        ev.preventDefault();
        cmdkActiveIdx = (cmdkActiveIdx - 1 + cmdkFiltered.length) % cmdkFiltered.length;
        renderCommandList($("cmdk-input").value);
      } else if (ev.key === "Enter" && cmdkFiltered[cmdkActiveIdx]) {
        ev.preventDefault();
        const chosen = cmdkFiltered[cmdkActiveIdx];
        closeCmdkModal();
        chosen.run();
      }
    });
  }

  document.addEventListener("keydown", (ev) => {
    const tag = ev.target && ev.target.tagName ? ev.target.tagName.toUpperCase() : "";
    const inEditable = tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT";
    if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "k") {
      ev.preventDefault();
      openCmdkModal();
      return;
    }
    if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "h") {
      ev.preventDefault();
      applyPrivacyMask(!isPrivacyMasked());
      return;
    }
    if (ev.altKey && !ev.ctrlKey && !ev.metaKey) {
      const k = ev.key.toLowerCase();
      if (k === "1") { ev.preventDefault(); switchView("overview"); return; }
      if (k === "2") { ev.preventDefault(); switchView("send"); return; }
      if (k === "3") { ev.preventDefault(); switchView("exchange"); return; }
      if (k === "4") { ev.preventDefault(); switchView("hardware"); return; }
      if (k === "5") { ev.preventDefault(); switchView("contacts"); return; }
      if (k === "r") { ev.preventDefault(); openReceiveModal(); return; }
      if (k === "u") { ev.preventDefault(); openUriModal(); return; }
      if (k === "t") { ev.preventDefault(); applyTheme((document.documentElement.getAttribute("data-theme") || "dark") === "light" ? "dark" : "light"); return; }
      if (k === "l") { ev.preventDefault(); if ($("btn-wallet-lock")) $("btn-wallet-lock").click(); return; }
    }
    if (!inEditable && ev.key === "?") {
      ev.preventDefault();
      openShortcutsModal();
      return;
    }
    if (ev.key === "Escape") {
      closeCmdkModal();
      closeUriModal();
      closeShortcutsModal();
    }
  });

  // ---- Trust-Adaptive 1-Tap Checkout, Instant POS Mode, & Order Hub ----
  let lastPosUri = "";

  if ($("btn-cm-chk-eval")) {
    $("btn-cm-chk-eval").addEventListener("click", async () => {
      const uri = ($("cm-chk-uri").value || "").trim();
      const banner = $("cm-chk-strip-banner");
      const out = $("out-cm-chk-eval");
      if (!uri) {
        out.textContent = "Paste a signed mastercoin://pay?... or mastercoin://escrow?... link first.";
        return;
      }
      const payload = {
        uri,
        buyer_pay_asset: $("cm-chk-asset").value || "msc-shielded",
        buyer_btc_gas_sats: Math.max(0, Math.trunc(Number($("cm-chk-btc-gas").value) || 0)),
        max_slippage_bps: Math.max(0, Math.trunc(Number($("cm-chk-slip").value) || 50)),
      };
      const signedBadgeRaw = ($("cm-chk-signed-badge") ? $("cm-chk-signed-badge").value : "").trim();
      if (signedBadgeRaw) {
        let parsedBadge = null;
        try {
          parsedBadge = JSON.parse(signedBadgeRaw);
        } catch (_err) {
          out.textContent = "Signed L1 MSC Badge must be valid MCBG-L1-V1 JSON.";
          return;
        }
        if (!parsedBadge || typeof parsedBadge !== "object" || Array.isArray(parsedBadge)) {
          out.textContent = "Signed L1 MSC Badge must be a JSON object with signature.";
          return;
        }
        payload.signed_badge = parsedBadge;
      }
      const rateRaw = ($("cm-chk-rate").value || "").trim();
      if (rateRaw) {
        if (!/^\d+$/.test(rateRaw)) {
          out.textContent = "Swap rate (e8) must be positive integer digits only.";
          return;
        }
        payload.swap_rate_pay_per_settle_e8 = rateRaw;
      }
      out.textContent = "Verifying signature, local WoT trust strip & zero-gas route…";
      const res = await api("POST", "/api/v1/commerce/checkout/evaluate", payload);
      out.textContent = pretty(res.data);
      if (banner && res.ok && res.data && res.data.trust_strip) {
        const ts = res.data.trust_strip;
        banner.textContent = ts.headline || "";
        banner.className =
          ts.recommendation === "blocked_revoked"
            ? "compliance-box warn"
            : "compliance-box ok";
      }
    });
  }

  if ($("btn-pos-create")) {
    $("btn-pos-create").addEventListener("click", async () => {
      const out = $("out-pos-invoice");
      const qrImg = $("pos-qr-img");
      const amount_decimal = ($("pos-inv-amount").value || "").trim();
      const settle_asset = ($("pos-inv-asset").value || "sUSDT").trim();
      const invoice_label = ($("pos-inv-label").value || "POS Checkout").trim();
      const merchant_payout_address = ($("pos-inv-addr").value || "").trim();
      if (!merchant_payout_address) {
        out.textContent = "Enter a valid Class C Merchant Payout Address first.";
        return;
      }
      const splits = [];
      const splitAddr = ($("pos-split-addr").value || "").trim();
      if (splitAddr) {
        splits.push({
          label: ($("pos-split-label").value || "Split").trim(),
          recipient_address: splitAddr,
          share_bps: Math.trunc(Number($("pos-split-bps").value) || 0),
        });
      }
      out.textContent = "Generating signed POS link, Class C split breakdown & ISO QR…";
      const res = await api("POST", "/api/v1/commerce/pos/invoice", {
        amount_decimal,
        settle_asset,
        invoice_label,
        merchant_payout_address,
        splits,
      });
      out.textContent = pretty(res.data);
      if (res.ok && res.data && res.data.ok) {
        lastPosUri = res.data.uri || "";
        if (
          qrImg &&
          typeof res.data.qr_svg_data_uri === "string" &&
          res.data.qr_svg_data_uri.startsWith("data:image/svg+xml;base64,")
        ) {
          qrImg.src = res.data.qr_svg_data_uri;
          qrImg.style.display = "";
        }
      } else if (qrImg) {
        qrImg.removeAttribute("src");
        qrImg.style.display = "none";
      }
    });
  }

  if ($("btn-pos-use-in-chk")) {
    $("btn-pos-use-in-chk").addEventListener("click", () => {
      if (!lastPosUri) {
        $("out-pos-invoice").textContent = "Generate a signed POS invoice first.";
        return;
      }
      $("cm-chk-uri").value = lastPosUri;
      showToast("Copied signed POS link to Checkout Evaluator");
    });
  }

  async function refreshOrderHub() {
    const out = $("out-order-hub");
    if (!out) return;
    const res = await api("GET", "/api/v1/commerce/orders");
    out.textContent = pretty(res.data);
  }

  if ($("btn-oh-refresh")) {
    $("btn-oh-refresh").addEventListener("click", refreshOrderHub);
  }

  if ($("btn-oh-create")) {
    $("btn-oh-create").addEventListener("click", async () => {
      const out = $("out-order-hub");
      const res = await api("POST", "/api/v1/commerce/orders/create", {
        merchant_label: ($("oh-merchant-label").value || "").trim(),
        merchant_pubkey: ($("oh-merchant-pk").value || "").trim(),
        buyer_pubkey: ($("oh-buyer-pk").value || "").trim(),
        amount_decimal: ($("oh-amount-dec").value || "").trim(),
        asset_symbol: ($("oh-asset").value || "sUSDT").trim(),
        enable_oops_undo: Boolean($("oh-enable-undo").checked),
      });
      out.textContent = pretty(res.data);
      if (res.ok && res.data && res.data.order && res.data.order.order_id) {
        $("oh-selected-id").value = res.data.order.order_id;
      }
    });
  }

  if ($("btn-oh-undo")) {
    $("btn-oh-undo").addEventListener("click", async () => {
      const order_id = ($("oh-selected-id").value || "").trim();
      if (!order_id) {
        $("out-order-hub").textContent = "Select or enter an Order ID first.";
        return;
      }
      const res = await api("POST", "/api/v1/commerce/orders/undo", { order_id });
      $("out-order-hub").textContent = pretty(res.data);
    });
  }

  if ($("btn-oh-finalize")) {
    $("btn-oh-finalize").addEventListener("click", async () => {
      const res = await api("POST", "/api/v1/commerce/orders/status", {
        action: "finalize_matured",
      });
      $("out-order-hub").textContent = pretty(res.data);
    });
  }

  if ($("btn-oh-shipped")) {
    $("btn-oh-shipped").addEventListener("click", async () => {
      const order_id = ($("oh-selected-id").value || "").trim();
      if (!order_id) {
        $("out-order-hub").textContent = "Select or enter an Order ID first.";
        return;
      }
      const res = await api("POST", "/api/v1/commerce/orders/status", {
        order_id,
        action: "shipped",
      });
      $("out-order-hub").textContent = pretty(res.data);
    });
  }

  if ($("btn-oh-confirm")) {
    $("btn-oh-confirm").addEventListener("click", async () => {
      const order_id = ($("oh-selected-id").value || "").trim();
      if (!order_id) {
        $("out-order-hub").textContent = "Select or enter an Order ID first.";
        return;
      }
      const res = await api("POST", "/api/v1/commerce/orders/status", {
        order_id,
        action: "confirm_delivery",
      });
      $("out-order-hub").textContent = pretty(res.data);
    });
  }

  if ($("btn-oh-claim")) {
    $("btn-oh-claim").addEventListener("click", async () => {
      const order_id = ($("oh-selected-id").value || "").trim();
      if (!order_id) {
        $("out-order-hub").textContent = "Select or enter an Order ID first.";
        return;
      }
      const note = ($("oh-chat-msg").value || "").trim() || "Item not delivered / damaged";
      const res = await api("POST", "/api/v1/commerce/orders/status", {
        order_id,
        action: "open_claim",
        reason: note,
      });
      $("out-order-hub").textContent = pretty(res.data);
    });
  }

  if ($("btn-oh-chat-send")) {
    $("btn-oh-chat-send").addEventListener("click", async () => {
      const order_id = ($("oh-selected-id").value || "").trim();
      const sender_sk_hex = ($("oh-chat-sk").value || "").trim();
      const recipient_pubkey = ($("oh-chat-rcpt").value || "").trim();
      const plaintext = ($("oh-chat-msg").value || "").trim();
      $("oh-chat-sk").value = "";
      if (!order_id || !sender_sk_hex || !recipient_pubkey || !plaintext) {
        $("out-order-hub").textContent =
          "Provide Order ID, 64-hex Sender Secret Key, 66-hex Recipient Pubkey, and message text.";
        return;
      }
      const res = await api("POST", "/api/v1/commerce/orders/chat", {
        order_id,
        category: "shipping",
        sender_sk_hex,
        recipient_pubkey,
        plaintext,
      });
      $("oh-chat-msg").value = "";
      $("out-order-hub").textContent = pretty(res.data);
    });
  }

  if ($("btn-oh-confirm-funding")) {
    $("btn-oh-confirm-funding").addEventListener("click", async () => {
      const order_id = ($("oh-selected-id").value || "").trim();
      const raw = ($("oh-funding-json") ? $("oh-funding-json").value : "").trim();
      if (!order_id || !raw) {
        $("out-order-hub").textContent =
          "Provide Selected Order ID and verified Funding Confirmation JSON (funding_txid, funding_vout, dual-signed settlement_receipt).";
        return;
      }
      let parsed = null;
      try {
        parsed = JSON.parse(raw);
      } catch (_err) {
        $("out-order-hub").textContent = "Funding Confirmation payload must be valid JSON.";
        return;
      }
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        $("out-order-hub").textContent = "Funding Confirmation payload must be a JSON object.";
        return;
      }
      const res = await api("POST", "/api/v1/commerce/orders/confirm-funding", {
        ...parsed,
        order_id,
      });
      $("out-order-hub").textContent = pretty(res.data);
    });
  }

  if ($("btn-oh-receipt")) {
    $("btn-oh-receipt").addEventListener("click", async () => {
      const order_id = ($("oh-selected-id").value || "").trim();
      const trusted_witness_pubkey = ($("oh-witness-pk") ? $("oh-witness-pk").value : "").trim();
      const trusted_receipt_signer_pubkey = ($("oh-signer-pk") ? $("oh-signer-pk").value : "").trim();
      const witness_sk_hex = ($("oh-witness-sk") ? $("oh-witness-sk").value : "").trim();
      const receipt_signer_sk_hex = ($("oh-signer-sk") ? $("oh-signer-sk").value : "").trim();
      if ($("oh-witness-sk")) $("oh-witness-sk").value = "";
      if ($("oh-signer-sk")) $("oh-signer-sk").value = "";
      if (
        !order_id ||
        !trusted_witness_pubkey ||
        !trusted_receipt_signer_pubkey ||
        !witness_sk_hex ||
        !receipt_signer_sk_hex
      ) {
        $("out-order-hub").textContent =
          "Provide a Paid Order ID plus caller-pinned Witness & Receipt Signer pubkeys and local signing keys.";
        return;
      }
      const res = await api("POST", "/api/v1/commerce/orders/receipt-proof", {
        order_id,
        trusted_witness_pubkey,
        trusted_receipt_signer_pubkey,
        witness_sk_hex,
        receipt_signer_sk_hex,
      });
      $("out-order-hub").textContent = pretty(res.data);
    });
  }

  if ($("btn-oh-csv")) {
    $("btn-oh-csv").addEventListener("click", async () => {
      try {
        const resp = await window.fetch("/api/v1/commerce/orders/csv", {
          method: "GET",
          credentials: "same-origin",
        });
        const csvText = await resp.text();
        if (!resp.ok) {
          $("out-order-hub").textContent = csvText;
          return;
        }
        $("out-order-hub").textContent = csvText;
        const blob = new Blob([csvText], { type: "text/csv;charset=utf-8" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = "mastercoin-orders.csv";
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        setTimeout(() => URL.revokeObjectURL(url), 5000);
      } catch (err) {
        $("out-order-hub").textContent = "CSV export failed: " + String(err);
      }
    });
  }

  if ($("btn-st-seal")) {
    $("btn-st-seal").addEventListener("click", async () => {
      const out = $("out-stealth-comm");
      const recipient_subaddress = ($("st-recipient-subaddr").value || "").trim();
      const body = ($("st-body").value || "").replace(/\r\n/g, "\n");
      const auth_mode = $("st-auth-mode").value || "anonymous";
      const secretRaw = ($("st-auth-secret").value || "").trim();
      $("st-auth-secret").value = "";
      if (!recipient_subaddress || !body.trim()) {
        out.textContent = "Provide a recipient msc1.../tmsc1.../rmsc1... subaddress and message body.";
        return;
      }
      const payload = {
        recipient_subaddress,
        kind: $("st-msg-kind").value || "inquiry",
        bucket_bytes: Math.trunc(Number($("st-bucket-bytes").value) || 2048),
        auth_mode,
        body,
      };
      const reply = ($("st-reply-subaddr").value || "").trim();
      if (reply) payload.reply_subaddress = reply;
      if (auth_mode === "subaddress_spend_key") {
        if (!secretRaw) {
          out.textContent = "Provide a 64-hex wallet seed for SubaddressSpendKey Schnorr proof.";
          return;
        }
        payload.wallet_seed_hex = secretRaw;
      } else if (auth_mode === "seller_identity_key") {
        if (!secretRaw) {
          out.textContent = "Provide a 64-hex seller identity secret key for SellerIdentityKey ECDSA proof.";
          return;
        }
        payload.identity_sk_hex = secretRaw;
      }
      out.textContent = "Sealing hybrid post-quantum MSCM1 stealth envelope…";
      const res = await api("POST", "/api/v1/commerce/stealth/seal", payload);
      out.textContent = pretty(res.data);
      if (res.ok && res.data && res.data.ok) {
        if ($("st-envelope-hex")) $("st-envelope-hex").value = res.data.envelope_hex || "";
        if ($("st-audit-key-hex")) $("st-audit-key-hex").value = res.data.msg_audit_key_hex || "";
      }
    });
  }

  if ($("btn-st-scan")) {
    $("btn-st-scan").addEventListener("click", async () => {
      const out = $("out-stealth-comm");
      const wallet_seed_hex = ($("st-scan-seed").value || "").trim();
      $("st-scan-seed").value = "";
      const rawEnvs = ($("st-envelope-hex").value || "")
        .split(/[\s,]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      if (!wallet_seed_hex || rawEnvs.length === 0) {
        out.textContent = "Provide a 64-hex wallet seed and at least 1 MSCM1 envelope hex to scan.";
        return;
      }
      out.textContent = "Scanning " + rawEnvs.length + " envelope(s) in O(1) via SubaddressViewKey…";
      const res = await api("POST", "/api/v1/commerce/stealth/scan", {
        wallet_seed_hex,
        envelopes_hex: rawEnvs,
      });
      out.textContent = pretty(res.data);
    });
  }

  if ($("btn-st-audit-open")) {
    $("btn-st-audit-open").addEventListener("click", async () => {
      const out = $("out-stealth-comm");
      const envelope_hex = ($("st-envelope-hex").value || "").trim();
      const msg_audit_key_hex = ($("st-audit-key-hex").value || "").trim();
      if (!envelope_hex || !msg_audit_key_hex) {
        out.textContent = "Provide both an MSCM1 envelope hex and its 64-hex msg_audit_key.";
        return;
      }
      out.textContent = "Verifying single-message MSCM1 MAC & sender proof with arbiter msg_audit_key…";
      const res = await api("POST", "/api/v1/commerce/stealth/audit-open", {
        envelope_hex,
        msg_audit_key_hex,
      });
      out.textContent = pretty(res.data);
    });
  }

  if ($("btn-pd-preview")) {
    $("btn-pd-preview").addEventListener("click", async () => {
      const out = $("out-privacy-dial");
      const seller_pubkey = ($("pd-seller-pk").value || "").trim();
      const audience = $("pd-audience").value || "public";
      const reputation = $("pd-reputation").value || "threshold_only";
      const contact_mode = $("pd-contact-mode").value || "stealth_subaddress_only";
      const targetParam = ($("pd-target-param").value || "").trim();
      const circleKey = ($("pd-circle-key").value || "").trim();
      $("pd-circle-key").value = "";
      if (!seller_pubkey) {
        out.textContent = "Enter a 66-hex Seller Identity Pubkey first.";
        return;
      }
      const payload = {
        seller_pubkey,
        audience,
        reputation,
        contact_mode,
        min_happy_trades: Math.max(0, Math.trunc(Number($("pd-min-trades").value) || 0)),
        min_avg_rating_milli: Math.max(0, Math.trunc(Number($("pd-min-rating").value) || 0)),
        max_reviews: Math.max(0, Math.trunc(Number($("pd-max-reviews").value) || 0)),
        include_comments: Boolean($("pd-include-comments").checked),
        include_l1_badge: Boolean($("pd-include-badge").checked),
        l1_badge_tier: $("pd-include-badge").checked ? "Veteran" : "",
      };
      if (audience === "trusted_circle") {
        payload.circle_name = targetParam || "Trusted Circle";
        payload.circle_key_hex = circleKey;
      } else if (audience === "direct_subaddress_only") {
        payload.buyer_subaddress = targetParam;
      }
      out.textContent = "Evaluating 3-axis Freebay Privacy Dial redaction policy…";
      const res = await api("POST", "/api/v1/commerce/privacy-dial/preview", payload);
      out.textContent = pretty(res.data);
    });
  }

  $("btn-refresh-all").addEventListener("click", () => {
    refreshWalletSetup();
    refreshHealth();
    refreshShieldedStatus();
    refreshBatcherStatus();
  });
  refreshWalletSetup().then(() => {
    refreshPlatformInfo();
    refreshHealth();
    refreshShieldedStatus();
    refreshPortfolio();
    refreshHomeBackupBanner();
    refreshBatcherStatus();
    consumePendingLaunchUri();
  });
  refreshContacts();
  refreshWatchOnlyWallets();
  scanHardwareDevices();
  refreshEstimate();
  refreshEasyExchange();
})();
