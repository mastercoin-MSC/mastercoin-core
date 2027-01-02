import {
  CATEGORIES, DCAN_RECORD_PROFILE, encodeDcanRecordAnchor, verifyDcanRecordProvenance,
  encodeQrByteM, filterListings, mergeIndexerResults, publicView,
  signListing, signTombstone, sealTrustedCircleListing, privToPubHex,
  buildCommerceLinkUri, buildMessagePreview, buildDoorstepPayload, verifyDoorstepClaim,
  buildWalletHandoffUrl, scoreSorters, trustStrip, deliveryLabel, sha256Hex, utf8ToBytes,
} from "./classifieds_engine.mjs";

const $ = (id) => document.getElementById(id);
const el = (tag, text, cls) => {
  const n = document.createElement(tag);
  if (text != null) n.textContent = String(text);
  if (cls) n.className = cls;
  return n;
};
const priv = (n) => {
  const b = new Uint8Array(32);
  b[31] = n;
  return b;
};
const now = Math.floor(Date.now() / 1000);
const exp = now + 86400 * 3;
const DEMO_SELLERS = [priv(1), priv(2), priv(3)];
const DEMO_PUBS = DEMO_SELLERS.map(privToPubHex);
const DEMO_CIRCLE_KEY = sha256Hex(utf8ToBytes("mastercoin-demo-trusted-circle-key-v1"));

// Local buyer Web-of-Trust scores keyed by sellerPubkey (never read from untrusted indexers).
const LOCAL_WOT_SCORES = new Map([
  [DEMO_PUBS[0], { verifiedBy: 12, trades: 34 }],
  [DEMO_PUBS[1], { verifiedBy: 4, trades: 9 }],
  [DEMO_PUBS[2], { verifiedBy: 20, trades: 51 }],
]);

function makeDemoRecordState(vaultId, ownerPubkey, epochSeq, seed) {
  const chainHashHex = sha256Hex(utf8ToBytes(seed));
  const anchor = encodeDcanRecordAnchor({ epochSeq, entryCount: 1, chainHashHex, profile: DCAN_RECORD_PROFILE });
  return verifyDcanRecordProvenance({
    vaultId,
    vaultStatus: "Active",
    ownerPubkey,
    dcanHex: anchor.dcanHex,
    chainHashHex,
    profile: DCAN_RECORD_PROFILE,
    legalHolds: [],
    holdReleases: [],
  }, ownerPubkey);
}

// Local DCAN v1 L1 record verification cache keyed by `${sellerPubkey}:${listingId}`.
const DEMO_RECORD_STATES = new Map([
  [`${DEMO_PUBS[0]}:bike-001`, makeDemoRecordState("vault-bike-001", DEMO_PUBS[0], 14, "demo-dcan-bike-001")],
  [`${DEMO_PUBS[2]}:lap-003`, makeDemoRecordState("vault-lap-003", DEMO_PUBS[2], 22, "demo-dcan-lap-003")],
]);

function demoData() {
  const photo = (s) => sha256Hex(utf8ToBytes(s));
  const mk = (privKey, fields) => signListing({
    photoHash: photo(fields.listingId),
    trustedCircle: false,
    revision: 1,
    expiresAt: exp,
    endsAt: exp,
    geohash: "9q8yy",
    delivery: "pickup",
    ...fields,
    sellerPubkey: privToPubHex(privKey),
  }, privKey);

  const bike = mk(DEMO_SELLERS[0], { listingId: "bike-001", title: "Steel commuter bike, tuned", category: "bikes", priceAtomic: "250000000", zip3: "941" });
  const sofa = mk(DEMO_SELLERS[1], { listingId: "sofa-002", title: "Leather sofa, pickup only", category: "furniture", priceAtomic: "400000000", zip3: "941", geohash: "9q8yz", delivery: "pickup" });
  const laptop = mk(DEMO_SELLERS[2], { listingId: "lap-003", title: "Laptop 16GB, wiped", category: "electronics", priceAtomic: "900000000", zip3: "606", geohash: "dp3wm", delivery: "shipped" });
  const circle = sealTrustedCircleListing({
    listingId: "circle-004",
    title: "TrustedCircle tool library pass",
    category: "tools",
    priceAtomic: "1000000",
    zip3: "941",
    geohash: "9q8yy",
    delivery: "pickup",
    revision: 1,
    expiresAt: exp,
    endsAt: exp,
    photoHash: photo("circle-004"),
    sellerPubkey: DEMO_PUBS[0],
  }, DEMO_SELLERS[0], DEMO_CIRCLE_KEY);
  const sold = mk(DEMO_SELLERS[1], { listingId: "sold-005", title: "Vintage camera (stale copy)", category: "electronics", priceAtomic: "700000000", zip3: "941" });
  const tomb = signTombstone({ listingId: "sold-005", kind: "SoldOut", revision: 2, sellerPubkey: DEMO_PUBS[1] }, DEMO_SELLERS[1]);
  const tampered = { ...bike, listingId: "bike-001", priceAtomic: "1" }; // signature no longer matches price
  return [
    { indexerId: "zip941-mirror-a", listings: [bike, sofa, sold], tombstones: [] },
    { indexerId: "global-indexer-b", listings: [bike, laptop, circle], tombstones: [tomb] },
    { indexerId: "rogue-indexer-c", listings: [tampered], tombstones: [] },
  ];
}

const rawResponses = demoData();
const enabledIndexers = new Set(rawResponses.map((r) => r.indexerId));
const revokedSellers = new Set();
let merged = mergeIndexerResults(rawResponses, { now });
let activeCategory = "";
let selectedKey = null;

function activeResponses() {
  return rawResponses.filter((r) => enabledIndexers.has(r.indexerId));
}

function clearActionSheet() {
  selectedKey = null;
  $("selected").textContent = "Select a listing card's action button.";
  $("action-panel").replaceChildren();
  $("qr-host").replaceChildren();
  $("action-out").textContent = "";
}

function renderFeeds(visibleVerifiedCount) {
  const host = $("feeds");
  host.replaceChildren();
  const fullMerged = mergeIndexerResults(rawResponses, { now });
  const rankedSorters = scoreSorters(rawResponses, fullMerged, {
    revokedSellers,
    recordStates: DEMO_RECORD_STATES,
  });

  rankedSorters.forEach((s, idx) => {
    const row = el("div", null, s.quarantined ? "sorter-row quarantined" : "sorter-row");
    const toggleWrap = el("label", null);
    const cb = document.createElement("input");
    cb.type = "checkbox";
    cb.checked = enabledIndexers.has(s.indexerId);
    cb.addEventListener("change", () => {
      if (cb.checked) enabledIndexers.add(s.indexerId);
      else enabledIndexers.delete(s.indexerId);
      merged = mergeIndexerResults(activeResponses(), { now });
      safeRender();
    });
    toggleWrap.append(cb, el("span", `#${idx + 1} ${s.indexerId}`));
    row.append(toggleWrap);

    const statusText = s.quarantined
      ? `QUARANTINED (${s.reasons.join(", ")})`
      : `${s.verifiedCount} verified · ${s.tombstonesSupplied} tombstones` +
        (s.omissionCount > 0 ? ` · ${s.omissionCount} omitted` : "") +
        (s.revokedSellerExposure > 0 ? ` · ${s.revokedSellerExposure} revoked` : "") +
        (s.legalHoldExposure > 0 ? ` · ${s.legalHoldExposure} legal hold` : "");
    row.append(el("span", statusText, "meta"));
    row.append(el("span", `${s.honestyScore}/100`, "sorter-score"));
    host.append(row);
  });

  $("quarantine").textContent = merged.quarantined.length
    ? "Quarantined sorters score 0/100 and serve no trust boost; forged/stale hits are dropped."
    : "";
  const revokedNote = revokedSellers.size
    ? ` · locally revoked sellers hidden: ${revokedSellers.size}`
    : "";
  // Never leak the count of undecrypted TrustedCircle listings in public status text.
  $("merge-status").textContent =
    `Verified listings: ${visibleVerifiedCount} · active sorters: ${enabledIndexers.size}/${rawResponses.length} · duplicates removed: ${merged.duplicatesRemoved} · tombstones applied: ${merged.tombstonesApplied.length}${revokedNote}`;
}

function renderQr(payload) {
  const host = $("qr-host");
  host.replaceChildren();
  const qr = encodeQrByteM(payload);
  const q = qr.quietZone;
  const total = qr.size + 2 * q;
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", `0 0 ${total} ${total}`);
  svg.setAttribute("width", "220");
  svg.setAttribute("height", "220");
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", "Payment QR");
  const bg = document.createElementNS("http://www.w3.org/2000/svg", "rect");
  bg.setAttribute("width", String(total));
  bg.setAttribute("height", String(total));
  bg.setAttribute("fill", "#ffffff");
  svg.append(bg);
  qr.modules.forEach((row, y) => row.forEach((on, x) => {
    if (!on) return;
    const r = document.createElementNS("http://www.w3.org/2000/svg", "rect");
    r.setAttribute("x", String(x + q));
    r.setAttribute("y", String(y + q));
    r.setAttribute("width", "1");
    r.setAttribute("height", "1");
    r.setAttribute("fill", "#000000");
    svg.append(r);
  }));
  host.append(svg);
}

function showAction(listing) {
  selectedKey = `${listing.sellerPubkey}:${listing.listingId}`;
  $("selected").textContent = `${listing.title} — ${listing.priceAtomic} atomic`;
  const panel = $("action-panel");
  panel.replaceChildren();
  // Immediately clear any prior listing's QR and URI output before binding new controls.
  $("qr-host").replaceChildren();
  const out = $("action-out");
  out.textContent = "";

  const buyerPub = privToPubHex(priv(9));
  const msgBtn = el("button", "Message Seller (MSCM1)");
  msgBtn.addEventListener("click", () => {
    const p = buildMessagePreview(listing, buyerPub, "Hi, is this still available?");
    out.textContent = JSON.stringify(p, null, 2);
    renderQr(p.scheme + ":" + p.listingId);
  });

  const payBtn = el("button", "Make Offer / 1-Tap Checkout");
  payBtn.addEventListener("click", () => {
    const link = buildCommerceLinkUri({
      kind: "pay",
      pk: listing.sellerPubkey,
      asset: "MSC",
      amt: listing.priceAtomic,
      net: "regtest",
      rails: ["msc-l1", "btc-ln"],
      exp,
    });
    out.textContent = (link.signed ? "" : "UNSIGNED DRAFT — sign in wallet before paying\n") + link.uri;
    renderQr(link.uri);
  });

  const escBtn = el("button", "Escrow terms", "secondary");
  escBtn.addEventListener("click", () => {
    const link = buildCommerceLinkUri({
      kind: "escrow",
      pk: listing.sellerPubkey,
      asset: "MSC",
      amt: listing.priceAtomic,
      net: "regtest",
      rails: ["msc-l1"],
      exp,
      arb: privToPubHex(priv(7)),
      to: 144,
      fee: 50,
    });
    out.textContent = (link.signed ? "" : "UNSIGNED DRAFT — sign in wallet before paying\n") + link.uri;
    renderQr(link.uri);
  });

  const doorBtn = el("button", "Doorstep QR Meetup", "secondary");
  doorBtn.addEventListener("click", () => {
    const demoTxid = sha256Hex(utf8ToBytes("demo-escrow-txid:" + listing.sellerPubkey + ":" + listing.listingId));
    const demoSecret = sha256Hex(utf8ToBytes("demo-doorstep-secret:" + listing.sellerPubkey + ":" + listing.listingId));
    const d = buildDoorstepPayload({ txid: demoTxid, tranche: 0, secret: demoSecret });
    const verified = verifyDoorstepClaim(d.uri, demoTxid, 0, d.deliveryPoint);
    out.textContent =
      "Doorstep QR Handoff (subscriptions.rs DoorstepDeliveryPair parity)\n" +
      "Upfront delivery_point (delivery_secret * G): " + d.deliveryPoint + "\n" +
      "Buyer shows this handoff QR at meetup for seller to scan & decrypt adaptor sig:\n" +
      d.uri + "\n" +
      "Local verification: " + (verified ? "PASS" : "FAIL");
    renderQr(d.uri);
  });

  const walletBtn = el("button", "Send to Wallet (window.mastercoin / PWA)");
  walletBtn.addEventListener("click", async () => {
    const link = buildCommerceLinkUri({
      kind: "pay",
      pk: listing.sellerPubkey,
      asset: "MSC",
      amt: listing.priceAtomic,
      net: "regtest",
      rails: ["msc-l1", "btc-ln"],
      exp,
    });
    if (
      typeof window !== "undefined" &&
      window.mastercoin &&
      typeof window.mastercoin.requestDraftCheckout === "function"
    ) {
      try {
        const res = await window.mastercoin.requestDraftCheckout({ draft: link.uri });
        out.textContent = "Extension checkout response:\n" + JSON.stringify(res, null, 2);
      } catch (err) {
        out.textContent =
          "Extension queued draft (confirm in wallet popup before paying):\n" +
          (err && err.message ? err.message : String(err));
      }
    } else {
      const handoffUrl = buildWalletHandoffUrl(link.uri);
      out.textContent =
        "No browser extension detected — open in Mastercoin PWA Wallet:\n" +
        handoffUrl +
        "\nUnsigned link — confirm and sign in your wallet before paying.";
    }
    renderQr(link.uri);
  });

  const revokeBtn = el(
    "button",
    revokedSellers.has(listing.sellerPubkey) ? "Unrevoke Seller (Local WoT)" : "Revoke Seller (Local WoT)",
    "secondary",
  );
  revokeBtn.addEventListener("click", () => {
    if (revokedSellers.has(listing.sellerPubkey)) revokedSellers.delete(listing.sellerPubkey);
    else revokedSellers.add(listing.sellerPubkey);
    clearActionSheet();
    safeRender();
  });

  const provText = listing.recordProvenance && listing.recordProvenance.verified
    ? `L1 Record Provenance (DCAN v1): vault ${listing.recordProvenance.vaultId} · epoch ${listing.recordProvenance.epochSeq} · profile ${listing.recordProvenance.profile}`
    : "L1 Record Provenance: unanchored listing (no DCAN v1 record supplied)";
  panel.append(el("p", provText, "meta"));
  panel.append(msgBtn, payBtn, escBtn, doorBtn, walletBtn, revokeBtn);
}

function render() {
  const circleKeyHex = $("circle").checked ? DEMO_CIRCLE_KEY : null;
  const recordVerifiedOnly = $("record-only").checked;
  const visibleVerifiedCount = merged.listings.filter((l) => {
    if (revokedSellers.has(l.sellerPubkey)) return false;
    const rec = DEMO_RECORD_STATES.get(`${l.sellerPubkey}:${l.listingId}`);
    if (rec && rec.legalHoldActive) return false;
    if (recordVerifiedOnly && !(rec && rec.verified)) return false;
    return publicView(l, { circleKeyHex, wotScores: LOCAL_WOT_SCORES }) !== null;
  }).length;
  renderFeeds(visibleVerifiedCount);

  const pills = $("pills");
  pills.replaceChildren();
  const all = el("button", "All", "pill");
  all.setAttribute("aria-pressed", String(!activeCategory));
  all.addEventListener("click", () => {
    activeCategory = "";
    safeRender();
  });
  pills.append(all);
  for (const c of CATEGORIES) {
    const b = el("button", c, "pill");
    b.setAttribute("aria-pressed", String(activeCategory === c));
    b.addEventListener("click", () => {
      activeCategory = c;
      safeRender();
    });
    pills.append(b);
  }

  const rows = filterListings(merged.listings, {
    query: $("q").value,
    category: activeCategory,
    maxPriceAtomic: $("maxprice").value || null,
    zip3: $("zip3").value || undefined,
    geohash: $("geohash").value || undefined,
    delivery: $("delivery").value || undefined,
    sort: $("sort").value,
    circleKeyHex,
    wotScores: LOCAL_WOT_SCORES,
    revokedSellers,
    enabledIndexers,
    seenOnByKey: merged.seenOn,
    recordStates: DEMO_RECORD_STATES,
    recordVerifiedOnly,
  });

  if (selectedKey && !rows.some((r) => `${r.sellerPubkey}:${r.listingId}` === selectedKey)) {
    clearActionSheet();
  }

  const host = $("cards");
  host.replaceChildren();
  if (!rows.length) {
    host.append(el("p", "No verified listings match. Private TrustedCircle listings stay hidden until unlocked."));
  }
  for (const l of rows) {
    const card = el("article", null, "card");
    card.append(el("div", "photo hash " + l.photoHash.slice(0, 16) + "…", "photo"));
    card.append(el("h3", l.title));
    card.append(el("div", l.priceAtomic + " atomic", "price"));
    card.append(el("div", `${l.category} · ZIP-3 ${l.zip3} · geohash ${l.geohash} · ${deliveryLabel(l.delivery)}`, "meta"));
    if (Array.isArray(l.seenOn) && l.seenOn.length) {
      card.append(el("div", `Seen on sorters: ${l.seenOn.join(", ")}`, "meta"));
    }
    card.append(el("div", trustStrip(l) + " · Opt-in Buyer Protection available at checkout", "trust"));
    card.append(el("span", l.trustedCircle ? "TrustedCircle · unlocked" : "Public", "badge"));
    if (l.recordProvenance && l.recordProvenance.verified) {
      card.append(el("span", "DCAN L1 Record Verified", "badge badge-record"));
    }
    const btn = el("button", "1-Tap Seller Actions");
    btn.addEventListener("click", () => showAction(l));
    card.append(el("div"));
    card.append(btn);
    host.append(card);
  }
}

function safeRender() {
  try {
    render();
  } catch (err) {
    $("merge-status").textContent = "Filter error: " + err.message;
  }
}

$("filters").addEventListener("submit", (e) => {
  e.preventDefault();
  safeRender();
});
$("circle").addEventListener("change", () => safeRender());
$("record-only").addEventListener("change", () => safeRender());
safeRender();
