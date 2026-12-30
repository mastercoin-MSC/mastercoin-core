import {
  CATEGORIES, encodeQrByteM, filterListings, mergeIndexerResults, signListing, signTombstone,
  privToPubHex, buildCommerceLinkUri, buildMessagePreview, buildDoorstepPayload,
  trustStrip, deliveryLabel, sha256Hex, utf8ToBytes,
} from "./classifieds_engine.mjs";

const $ = (id) => document.getElementById(id);
const el = (tag, text, cls) => { const n = document.createElement(tag); if (text != null) n.textContent = String(text); if (cls) n.className = cls; return n; };
const priv = (n) => { const b = new Uint8Array(32); b[31] = n; return b; };
const now = Math.floor(Date.now() / 1000);
const exp = now + 86400 * 3;

function demoData() {
  const sellers = [priv(1), priv(2), priv(3)];
  const pubs = sellers.map(privToPubHex);
  const photo = (s) => sha256Hex(utf8ToBytes(s));
  const mk = (privKey, fields) => signListing({ photoHash: photo(fields.listingId), trustedCircle: false, revision: 1, expiresAt: exp, endsAt: exp, geohash: "9q8yy", delivery: "pickup", ...fields, sellerPubkey: privToPubHex(privKey) }, privKey);
  const bike = mk(sellers[0], { listingId: "bike-001", title: "Steel commuter bike, tuned", category: "bikes", priceAtomic: "250000000", zip3: "941", trust: { verifiedBy: 12, trades: 34 } });
  const sofa = mk(sellers[1], { listingId: "sofa-002", title: "Leather sofa, pickup only", category: "furniture", priceAtomic: "400000000", zip3: "941", geohash: "9q8yz", delivery: "pickup", trust: { verifiedBy: 4, trades: 9 } });
  const laptop = mk(sellers[2], { listingId: "lap-003", title: "Laptop 16GB, wiped", category: "electronics", priceAtomic: "900000000", zip3: "606", geohash: "dp3wm", delivery: "shipped", trust: { verifiedBy: 20, trades: 51 } });
  const circle = mk(sellers[0], { listingId: "circle-004", title: "TrustedCircle tool library pass", category: "tools", priceAtomic: "1000000", zip3: "941", trustedCircle: true, trust: { verifiedBy: 8, trades: 12 } });
  const sold = mk(sellers[1], { listingId: "sold-005", title: "Vintage camera (stale copy)", category: "electronics", priceAtomic: "700000000", zip3: "941", trust: { verifiedBy: 2, trades: 3 } });
  const tomb = signTombstone({ listingId: "sold-005", kind: "SoldOut", revision: 2, sellerPubkey: pubs[1] }, sellers[1]);
  const tampered = { ...bike, listingId: "bike-001", priceAtomic: "1" }; // signature no longer matches price
  return [
    { indexerId: "zip941-mirror-a", listings: [bike, sofa, sold], tombstones: [] },
    { indexerId: "global-indexer-b", listings: [bike, laptop, circle], tombstones: [tomb] },
    { indexerId: "rogue-indexer-c", listings: [tampered], tombstones: [] },
  ];
}

let merged = mergeIndexerResults(demoData(), { now });
let activeCategory = "";

function renderFeeds() {
  const host = $("feeds"); host.replaceChildren();
  for (const name of ["zip941-mirror-a", "global-indexer-b", "rogue-indexer-c"]) {
    const q = merged.quarantined.find((x) => x.indexerId === name);
    const row = el("div", null);
    row.append(el("span", name + (q ? " — QUARANTINED: " + q.reasons.join(", ") : " — ok")));
    if (q) row.className = "quarantined";
    host.append(row);
  }
  $("quarantine").textContent = merged.quarantined.length ? "Quarantined indexers serve no trust boost; their forged/stale hits were dropped." : "";
  $("merge-status").textContent = `Verified listings: ${merged.listings.length} · duplicates removed: ${merged.duplicatesRemoved} · tombstones applied: ${merged.tombstonesApplied.length} (stale sold-005 removed everywhere)`;
}

function renderQr(payload) {
  const host = $("qr-host"); host.replaceChildren();
  const qr = encodeQrByteM(payload); const q = qr.quietZone; const total = qr.size + 2 * q;
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", `0 0 ${total} ${total}`); svg.setAttribute("width", "220"); svg.setAttribute("height", "220");
  svg.setAttribute("role", "img"); svg.setAttribute("aria-label", "Payment QR");
  const bg = document.createElementNS("http://www.w3.org/2000/svg", "rect");
  bg.setAttribute("width", String(total)); bg.setAttribute("height", String(total)); bg.setAttribute("fill", "#ffffff"); svg.append(bg);
  qr.modules.forEach((row, y) => row.forEach((on, x) => { if (!on) return; const r = document.createElementNS("http://www.w3.org/2000/svg", "rect"); r.setAttribute("x", String(x + q)); r.setAttribute("y", String(y + q)); r.setAttribute("width", "1"); r.setAttribute("height", "1"); r.setAttribute("fill", "#000000"); svg.append(r); }));
  host.append(svg);
}

function showAction(listing) {
  $("selected").textContent = `${listing.title} — ${listing.priceAtomic} atomic`;
  const panel = $("action-panel"); panel.replaceChildren();
  const out = $("action-out");
  const buyerPub = privToPubHex(priv(9));
  const msgBtn = el("button", "Message Seller (MSCM1)");
  msgBtn.addEventListener("click", () => {
    const p = buildMessagePreview(listing, buyerPub, "Hi, is this still available?");
    out.textContent = JSON.stringify(p, null, 2); renderQr(p.scheme + ":" + p.listingId);
  });
  const payBtn = el("button", "Make Offer / 1-Tap Checkout");
  payBtn.addEventListener("click", () => {
    const link = buildCommerceLinkUri({ kind: "pay", pk: listing.sellerPubkey, asset: "MSC", amt: listing.priceAtomic, net: "regtest", rails: ["msc-l1", "btc-ln"], exp });
    out.textContent = link.uri + (link.signed ? "" : "\nUNSIGNED DRAFT — sign in wallet before paying"); renderQr(link.uri);
  });
  const escBtn = el("button", "Escrow terms", "secondary");
  escBtn.addEventListener("click", () => {
    const link = buildCommerceLinkUri({ kind: "escrow", pk: listing.sellerPubkey, asset: "MSC", amt: listing.priceAtomic, net: "regtest", rails: ["msc-l1"], exp, arb: privToPubHex(priv(7)), to: 144, fee: 50 });
    out.textContent = link.uri; renderQr(link.uri);
  });
  const doorBtn = el("button", "Doorstep QR Meetup", "secondary");
  doorBtn.addEventListener("click", () => {
    const d = buildDoorstepPayload(listing, "demo-doorstep-secret-42");
    out.textContent = "Buyer shows this QR; seller scans the revealed delivery_secret to claim.\n" + d.payload + "\ncommitment=" + d.commitment;
    renderQr(d.payload);
  });
  panel.append(msgBtn, payBtn, escBtn, doorBtn);
}

function render() {
  renderFeeds();
  const pills = $("pills"); pills.replaceChildren();
  const all = el("button", "All", "pill"); all.setAttribute("aria-pressed", String(!activeCategory));
  all.addEventListener("click", () => { activeCategory = ""; render(); }); pills.append(all);
  for (const c of CATEGORIES) { const b = el("button", c, "pill"); b.setAttribute("aria-pressed", String(activeCategory === c)); b.addEventListener("click", () => { activeCategory = c; render(); }); pills.append(b); }
  const rows = filterListings(merged.listings, {
    query: $("q").value, category: activeCategory, maxPriceAtomic: $("maxprice").value || null,
    zip3: $("zip3").value || undefined, geohash: $("geohash").value || undefined,
    delivery: $("delivery").value || undefined, sort: $("sort").value, trustedCircleUnlocked: $("circle").checked,
  });
  const host = $("cards"); host.replaceChildren();
  if (!rows.length) host.append(el("p", "No verified listings match. Private TrustedCircle listings stay hidden until unlocked."));
  for (const l of rows) {
    const card = el("article", null, "card");
    card.append(el("div", "photo hash " + l.photoHash.slice(0, 16) + "…", "photo"));
    card.append(el("h3", l.title));
    card.append(el("div", l.priceAtomic + " atomic", "price"));
    card.append(el("div", `${l.category} · ZIP-3 ${l.zip3} · geohash ${l.geohash} · ${deliveryLabel(l.delivery)}`, "meta"));
    card.append(el("div", trustStrip(l) + " · Opt-in Buyer Protection available at checkout", "trust"));
    card.append(el("span", l.trustedCircle ? "TrustedCircle · unlocked" : "Public", "badge"));
    const btn = el("button", "1-Tap Seller Actions");
    btn.addEventListener("click", () => showAction(l));
    card.append(el("div")); card.append(btn);
    host.append(card);
  }
}
$("filters").addEventListener("submit", (e) => { e.preventDefault(); try { render(); } catch (err) { $("merge-status").textContent = "Filter error: " + err.message; } });
render();
