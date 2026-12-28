"use strict";
var ATOMIC_PER_COIN = 100000000n;
var BUYER_PROTECTION_BPS = 50n;
var UNDO_WINDOW_MINUTES = 45;

function parseAtomic(text) {
  if (typeof text !== "string") { throw new Error("amount must be a string"); }
  var t = text.trim();
  if (!/^(0|[1-9][0-9]*)(\.[0-9]{1,8})?$/.test(t)) { throw new Error("invalid 8-decimal amount"); }
  var parts = t.split(".");
  var whole = BigInt(parts[0]);
  var frac = parts.length > 1 ? BigInt((parts[1] + "00000000").slice(0, 8)) : 0n;
  return whole * ATOMIC_PER_COIN + frac;
}
function formatAtomic(value) {
  var v = BigInt(value);
  var neg = v < 0n;
  if (neg) { v = -v; }
  var whole = v / ATOMIC_PER_COIN;
  var frac = v % ATOMIC_PER_COIN;
  return (neg ? "-" : "") + whole.toString() + "." + frac.toString().padStart(8, "0");
}
function feeAtomic(amount, mode) {
  var a = BigInt(amount);
  if (mode === "protection") { return (a * BUYER_PROTECTION_BPS) / 10000n; }
  return 0n; // direct and escrow adaptor are 0%
}
function checkoutSummary(amountText, mode) {
  var subtotal = parseAtomic(amountText);
  var fee = feeAtomic(subtotal, mode);
  var labels = { direct: "0% Direct", protection: "+0.5% Buyer Protection", escrow: "0%-Escrow Digital Adaptor" };
  return { mode: mode, modeLabel: labels[mode] || labels.direct, subtotal: formatAtomic(subtotal),
    fee: formatAtomic(fee), total: formatAtomic(subtotal + fee), gas: "0.00000000",
    gasLabel: "0 BTC Sponsored Gas", undoWindowMinutes: UNDO_WINDOW_MINUTES };
}
function splitPayout(totalAtomic, sharesBps) {
  var total = BigInt(totalAtomic);
  var sum = sharesBps.reduce(function (a, b) { return a + b; }, 0);
  if (sum !== 10000) { throw new Error("shares must sum to 10000 bps"); }
  var out = [];
  var used = 0n;
  for (var i = 0; i < sharesBps.length; i++) {
    if (i === sharesBps.length - 1) { out.push(total - used); }
    else { var s = (total * BigInt(sharesBps[i])) / 10000n; out.push(s); used += s; }
  }
  return out; // BigInt parts; sum(out) === total exactly (conservation via last-share remainder)
}
function trustTier(verifiedTrades) {
  var n = Number(verifiedTrades) || 0;
  if (n >= 50) { return "Trusted Merchant"; }
  if (n >= 10) { return "Established Trader"; }
  if (n >= 1) { return "Verified Trader"; }
  return "Newcomer";
}
function trustStripText(verifiedTrades) {
  var n = Number(verifiedTrades) || 0;
  return "Trust: " + trustTier(n) + " · " + n + " verified trades";
}
function buildReceipt(order, disclosure) {
  var r = { type: "freebay-receipt", version: 1 };
  if (disclosure.seller) { r.seller = order.seller; }
  if (disclosure.amount) { r.amount = formatAtomic(parseAtomic(order.amount)); }
  if (disclosure.memo) { r.memo = order.memo; }
  return r; // selective disclosure: omitted fields are absent, never null-filled
}
function createPassport(name, seller) {
  return { type: "freebay-storefront-passport", version: 1, name: String(name || "my-store"), seller: String(seller || "") };
}
function qrCells(payload, size) {
  var n = size || 21;
  var h = 2166136261;
  var s = String(payload);
  for (var i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); }
  var cells = [];
  for (var y = 0; y < n; y++) { var row = []; for (var x = 0; x < n; x++) {
    h ^= (x * 31 + y * 17 + h); h = Math.imul(h ^ (h >>> 13), 16777619);
    var finder = (x < 7 && y < 7) || (x >= n - 7 && y < 7) || (x < 7 && y >= n - 7);
    row.push(finder ? ((x % 6 !== 0 && y % 6 !== 0) || x === 3 || y === 3) : ((h >>> 8) & 1) === 1);
  } cells.push(row); }
  return cells;
}

function el(tag, text) { var n = document.createElement(tag); if (text != null) { n.textContent = String(text); } return n; }
function api(path, opts) { return fetch(path, opts).then(function (r) {
  return r.json().catch(function () { return {}; }).then(function (j) { return { status: r.status, body: j }; });
}); }

function renderListings(listings, blind) {
  var list = document.getElementById("listing-list");
  list.replaceChildren();
  listings.forEach(function (item) {
    var li = el("li");
    li.appendChild(el("strong", item.title));
    li.appendChild(el("div", "Price: " + formatAtomic(BigInt(item.price_atomic)) + " · Status: " + item.status));
    li.appendChild(el("div", "Seller: " + (blind ? "Anonymous (blind review)" : item.seller)));
    li.appendChild(el("div", "Trust score: " + (item.trust_score != null ? item.trust_score : (item.seller_trust || 0)) + " · ID: " + item.id));
    if (item.auction_ends_at) { li.appendChild(el("div", "Auction ends: " + item.auction_ends_at + " (anti-snipe +300s in final 300s)")); }
    list.appendChild(li);
  });
  if (!listings.length) { list.appendChild(el("li", "No listings found.")); }
}

function renderQr(payload) {
  var host = document.getElementById("pos-qr");
  host.replaceChildren();
  var cells = qrCells(payload, 21);
  var svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("width", "210"); svg.setAttribute("height", "210");
  svg.setAttribute("viewBox", "0 0 21 21"); svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", "POS payment QR");
  cells.forEach(function (row, y) { row.forEach(function (on, x) {
    if (!on) { return; }
    var rect = document.createElementNS("http://www.w3.org/2000/svg", "rect");
    rect.setAttribute("x", String(x)); rect.setAttribute("y", String(y));
    rect.setAttribute("width", "1"); rect.setAttribute("height", "1");
    rect.setAttribute("fill", "#1a1d21"); svg.appendChild(rect);
  }); });
  host.appendChild(svg);
  host.appendChild(el("div", payload));
}

function init() {
  var trades = 0;
  document.getElementById("trust-strip").textContent = trustStripText(trades);
  document.getElementById("search-form").addEventListener("submit", function (ev) {
    ev.preventDefault();
    var q = document.getElementById("search-query").value;
    var cat = document.getElementById("search-category").value;
    var blind = document.getElementById("blind-toggle").checked;
    api("/api/v1/search", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ query: q, category: cat || null }) })
      .then(function (r) { renderListings(r.body.results || [], blind); });
  });
  document.getElementById("listing-form").addEventListener("submit", function (ev) {
    ev.preventDefault();
    var msg = document.getElementById("listing-msg");
    try {
      var payload = { seller: document.getElementById("listing-seller").value,
        title: document.getElementById("listing-title").value,
        price_atomic: parseAtomic(document.getElementById("listing-price").value).toString(),
        category: document.getElementById("listing-category").value,
        seller_verified: document.getElementById("listing-verified").checked };
      var end = document.getElementById("listing-auction-end").value.trim();
      if (end) { payload.auction_ends_at = end; }
      api("/api/v1/listings", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) })
        .then(function (r) { msg.textContent = r.status === 201 ? "Published: " + r.body.listing.id : "Error: " + (r.body.error || r.status); });
    } catch (e) { msg.textContent = "Error: " + e.message; }
  });
  document.getElementById("bid-form").addEventListener("submit", function (ev) {
    ev.preventDefault();
    var msg = document.getElementById("bid-msg");
    try {
      var payload = { listing_id: document.getElementById("bid-listing").value,
        bidder: document.getElementById("bid-bidder").value,
        amount_atomic: parseAtomic(document.getElementById("bid-amount").value).toString() };
      api("/api/v1/auctions/bid", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) })
        .then(function (r) { msg.textContent = r.status === 200
          ? "Bid accepted. Ends: " + r.body.listing.auction_ends_at + (r.body.listing.extended ? " (extended +300s)" : "")
          : "Error: " + (r.body.error || r.status); });
    } catch (e) { msg.textContent = "Error: " + e.message; }
  });
  document.getElementById("checkout-form").addEventListener("submit", function (ev) {
    ev.preventDefault();
    var out = document.getElementById("checkout-out");
    try {
      var mode = document.querySelector("input[name='mode']:checked").value;
      var s = checkoutSummary(document.getElementById("checkout-amount").value, mode);
      out.replaceChildren(el("div", s.modeLabel + " · Subtotal " + s.subtotal + " · Fee " + s.fee + " · Total " + s.total),
        el("div", s.gasLabel + " · Undo window: " + s.undoWindowMinutes + "m Undo Window"));
      trades += 1;
      document.getElementById("trust-strip").textContent = trustStripText(trades);
    } catch (e) { out.textContent = "Error: " + e.message; }
  });
  document.getElementById("order-form").addEventListener("submit", function (ev) {
    ev.preventDefault();
    var memo = document.getElementById("order-memo").value;
    // E2EE preview is local-only: the memo is shown on-device and never sent to the node.
    document.getElementById("order-memo-preview").textContent = "E2EE order-memo preview (on-device only): " + memo;
    var receipt = buildReceipt({ seller: "seller", amount: document.getElementById("checkout-amount").value, memo: memo },
      { seller: document.getElementById("disc-seller").checked, amount: document.getElementById("disc-amount").checked,
        memo: document.getElementById("disc-memo").checked });
    document.getElementById("receipt-json").textContent = JSON.stringify(receipt, null, 2);
  });
  document.getElementById("passport-export").addEventListener("click", function () {
    document.getElementById("passport-json").value = JSON.stringify(
      createPassport(document.getElementById("passport-name").value, document.getElementById("listing-seller").value), null, 2);
  });
  document.getElementById("passport-import").addEventListener("click", function () {
    var msg = document.getElementById("passport-msg");
    try {
      var p = JSON.parse(document.getElementById("passport-json").value);
      if (p.type !== "freebay-storefront-passport") { throw new Error("not a Freebay passport"); }
      document.getElementById("passport-name").value = p.name || "";
      msg.textContent = "Imported storefront: " + p.name;
    } catch (e) { msg.textContent = "Import error: " + e.message; }
  });
  document.getElementById("pos-form").addEventListener("submit", function (ev) {
    ev.preventDefault();
    var out = document.getElementById("pos-split");
    try {
      var total = parseAtomic(document.getElementById("pos-total").value);
      var sellerBps = Number(document.getElementById("pos-seller-bps").value);
      var feeBps = Number(document.getElementById("pos-fee-bps").value);
      var parts = splitPayout(total, [sellerBps, feeBps]);
      renderQr("freebay:pay?amount=" + total.toString());
      out.textContent = "Split: seller " + formatAtomic(parts[0]) + " · fee " + formatAtomic(parts[1]) + " · total " + formatAtomic(total);
    } catch (e) { out.textContent = "Error: " + e.message; }
  });
  api("/api/v1/search", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ query: "" }) })
    .then(function (r) { renderListings(r.body.results || [], false); }).catch(function () {});
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") { document.addEventListener("DOMContentLoaded", init); } else { init(); }
}
if (typeof module !== "undefined" && module.exports) {
  module.exports = { ATOMIC_PER_COIN: ATOMIC_PER_COIN, parseAtomic: parseAtomic, formatAtomic: formatAtomic,
    feeAtomic: feeAtomic, checkoutSummary: checkoutSummary, splitPayout: splitPayout,
    trustTier: trustTier, trustStripText: trustStripText, buildReceipt: buildReceipt,
    createPassport: createPassport, qrCells: qrCells };
}

