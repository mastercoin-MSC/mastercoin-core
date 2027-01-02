/**
 * Browser controller for Mastercoin Listing Studio & Hash-Verified Buyer Gallery.
 *
 * Security invariants:
 * - Strict DOM API only (createElement / textContent; zero raw HTML string sinks).
 * - Zero external network requests; photos scrubbed locally on `<canvas>` to strip
 *   EXIF/GPS/camera metadata before hashing or AEAD encryption.
 * - Fail-closed runtime privacy gating: public commerce works in web & native;
 *   compromised high-privacy live publish is hard-closed in browsers and routed
 *   to Offline `.mclisting` bundle export for `mastercoin-qt` / `mastercoin-desktop`.
 */

import {
  ALLOWED_IMAGE_MIMES,
  ALLOWED_VIDEO_MIMES,
  LISTING_TEMPLATES,
  MAX_LISTING_MEDIA_HASHES,
  buildChatShareSnippet,
  buildMclistingBundle,
  buildWalletCheckoutHandoff,
  createPublishJitterWindow,
  detectRuntimeSurface,
  enforceRuntimePrivacyPolicy,
  evaluateRuntimeCapabilities,
  formatAtomicPrice,
  generateMediaKey,
  inspectMediaSafety,
  parseSafeSummaryAst,
  quantizeTimestamp,
  verifyMclistingBundle,
} from "./studio_engine.mjs";
import { bytesToHex, hexToBytes } from "../../sdk/mastercoin-commerce-js/src/listing_media.mjs";
import { sha256Hex } from "../../sdk/mastercoin-commerce-js/src/crypto.mjs";

const state = {
  media: [], // [{ id, bytes, mime, mediaKind, sha256, previewUrl, alt, exifStripped, warnings }]
  galleryBundles: [], // [{ bundle, verifyResult, shareSnippet, mediaUrls }]
  lastBundle: null,
  lastCircleKeyHex: null,
  redactIndex: -1,
  lightboxItem: null,
  lightboxMediaIdx: 0,
};

const $ = (id) => document.getElementById(id);

function clearNode(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function activeSurface() {
  const sel = $("surface-select").value;
  return sel === "auto" ? detectRuntimeSurface() : sel;
}

/**
 * Re-encode an image file through an offscreen canvas to strip ALL EXIF, GPS,
 * camera serials, timestamps, and ICC profiles, and resize to max 1600px.
 * @param {File} file
 */
async function scrubImageFile(file) {
  const bitmap = await createImageBitmap(file);
  const maxDim = 1600;
  let { width, height } = bitmap;
  if (width > maxDim || height > maxDim) {
    const scale = maxDim / Math.max(width, height);
    width = Math.max(1, Math.round(width * scale));
    height = Math.max(1, Math.round(height * scale));
  }
  const canvas = document.createElement("canvas");
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext("2d");
  ctx.drawImage(bitmap, 0, 0, width, height);
  bitmap.close();

  const blob = await new Promise((resolve) =>
    canvas.toBlob((b) => resolve(b), "image/webp", 0.86)
  );
  const fallbackBlob =
    blob && blob.type === "image/webp"
      ? blob
      : await new Promise((resolve) => canvas.toBlob((b) => resolve(b), "image/jpeg", 0.88));
  const bytes = new Uint8Array(await fallbackBlob.arrayBuffer());
  const safety = inspectMediaSafety(bytes);
  if (!safety.safe) {
    throw new Error(safety.error || "Image failed safety verification");
  }
  return {
    bytes,
    mime: safety.mime,
    mediaKind: "image",
    sha256: sha256Hex(bytes),
    previewUrl: URL.createObjectURL(new Blob([bytes], { type: safety.mime })),
    exifStripped: !safety.hasExifOrMetadata,
    warnings: safety.detectedMarkers,
  };
}

/**
 * Validate a short WebM/MP4 video clip locally (magic bytes, size cap, container metadata scan).
 * @param {File} file
 */
async function inspectVideoFile(file) {
  const bytes = new Uint8Array(await file.arrayBuffer());
  const safety = inspectMediaSafety(bytes);
  if (!safety.safe || safety.mediaKind !== "video") {
    throw new Error(safety.error || "Unsupported video format (WebM or MP4 only)");
  }
  return {
    bytes,
    mime: safety.mime,
    mediaKind: "video",
    sha256: sha256Hex(bytes),
    previewUrl: URL.createObjectURL(new Blob([bytes], { type: safety.mime })),
    exifStripped: !safety.hasExifOrMetadata,
    warnings: safety.detectedMarkers,
  };
}

async function handleFiles(fileList) {
  for (const file of Array.from(fileList || [])) {
    if (state.media.length >= MAX_LISTING_MEDIA_HASHES) {
      alert(`Maximum ${MAX_LISTING_MEDIA_HASHES} media items per listing.`);
      break;
    }
    try {
      let item;
      if (ALLOWED_IMAGE_MIMES.includes(file.type)) {
        item = await scrubImageFile(file);
      } else if (ALLOWED_VIDEO_MIMES.includes(file.type)) {
        item = await inspectVideoFile(file);
      } else {
        throw new Error(`Unsupported file type: ${file.type || file.name}`);
      }
      state.media.push({
        id: `${Date.now()}-${Math.random().toString(16).slice(2)}`,
        ...item,
        alt: "",
      });
    } catch (err) {
      alert(`Rejected ${file.name}: ${err.message}`);
    }
  }
  renderMediaStrip();
  renderLivePreview();
}

function renderMediaStrip() {
  const strip = $("media-strip");
  clearNode(strip);
  $("media-counter").textContent = `${state.media.length} / ${MAX_LISTING_MEDIA_HASHES}`;

  state.media.forEach((item, idx) => {
    const card = el("div", "media-thumb-card");
    const frame = el("div", "media-thumb-frame");
    if (item.mediaKind === "video") {
      const vid = document.createElement("video");
      vid.src = item.previewUrl;
      vid.muted = true;
      vid.playsInline = true;
      vid.preload = "metadata";
      frame.appendChild(vid);
    } else {
      const img = document.createElement("img");
      img.src = item.previewUrl;
      img.alt = item.alt || `Listing media ${idx + 1}`;
      frame.appendChild(img);
    }
    card.appendChild(frame);

    const badges = el("div", "chip-row");
    badges.appendChild(el("span", "badge", idx === 0 ? "Cover" : `#${idx + 1}`));
    badges.appendChild(
      el(
        "span",
        item.exifStripped ? "badge ok" : "badge warn",
        item.exifStripped ? "Metadata Clean" : `Metadata: ${item.warnings.join(",")}`
      )
    );
    card.appendChild(badges);

    card.appendChild(el("small", "hint", `sha256: ${item.sha256.slice(0, 12)}…`));

    const altInput = document.createElement("input");
    altInput.type = "text";
    altInput.placeholder = "Alt text / caption";
    altInput.maxLength = 200;
    altInput.value = item.alt;
    altInput.addEventListener("input", () => {
      item.alt = altInput.value;
    });
    card.appendChild(altInput);

    const controls = el("div", "thumb-controls");
    if (idx > 0) {
      const coverBtn = el("button", "btn-secondary", "Set Cover");
      coverBtn.type = "button";
      coverBtn.addEventListener("click", () => {
        const [moved] = state.media.splice(idx, 1);
        state.media.unshift(moved);
        renderMediaStrip();
        renderLivePreview();
      });
      controls.appendChild(coverBtn);
    }
    if (item.mediaKind === "image") {
      const redactBtn = el("button", "btn-secondary", "Redact");
      redactBtn.type = "button";
      redactBtn.addEventListener("click", () => openRedactionModal(idx));
      controls.appendChild(redactBtn);
    }
    const rmBtn = el("button", "btn-secondary", "Remove");
    rmBtn.type = "button";
    rmBtn.addEventListener("click", () => {
      URL.revokeObjectURL(item.previewUrl);
      state.media.splice(idx, 1);
      renderMediaStrip();
      renderLivePreview();
    });
    controls.appendChild(rmBtn);
    card.appendChild(controls);
    strip.appendChild(card);
  });
}

function openRedactionModal(idx) {
  state.redactIndex = idx;
  const item = state.media[idx];
  const dialog = $("redact-dialog");
  const canvas = $("redact-canvas");
  const ctx = canvas.getContext("2d");

  const img = new Image();
  img.onload = () => {
    canvas.width = img.width;
    canvas.height = img.height;
    ctx.drawImage(img, 0, 0);
    dialog.showModal();
  };
  img.src = item.previewUrl;
}

function wireRedactionCanvas() {
  const canvas = $("redact-canvas");
  const ctx = canvas.getContext("2d");
  let drawing = false;

  const paint = (ev) => {
    if (!drawing) return;
    const rect = canvas.getBoundingClientRect();
    const sx = canvas.width / rect.width;
    const sy = canvas.height / rect.height;
    const x = (ev.clientX - rect.left) * sx;
    const y = (ev.clientY - rect.top) * sy;
    const radius = Math.max(18, Math.round(Math.min(canvas.width, canvas.height) * 0.035));
    ctx.fillStyle = "#000000";
    ctx.fillRect(x - radius, y - radius, radius * 2, radius * 2);
  };

  canvas.addEventListener("pointerdown", (ev) => {
    drawing = true;
    paint(ev);
  });
  window.addEventListener("pointerup", () => {
    drawing = false;
  });
  canvas.addEventListener("pointermove", paint);

  $("redact-close").addEventListener("click", () => $("redact-dialog").close());
  $("redact-save").addEventListener("click", async () => {
    const idx = state.redactIndex;
    if (idx < 0 || !state.media[idx]) return;
    const blob = await new Promise((resolve) => canvas.toBlob((b) => resolve(b), "image/webp", 0.88));
    const bytes = new Uint8Array(await blob.arrayBuffer());
    const safety = inspectMediaSafety(bytes);
    if (!safety.safe) return;
    URL.revokeObjectURL(state.media[idx].previewUrl);
    state.media[idx].bytes = bytes;
    state.media[idx].mime = safety.mime;
    state.media[idx].sha256 = sha256Hex(bytes);
    state.media[idx].previewUrl = URL.createObjectURL(new Blob([bytes], { type: safety.mime }));
    state.media[idx].exifStripped = !safety.hasExifOrMetadata;
    $("redact-dialog").close();
    renderMediaStrip();
    renderLivePreview();
  });
}

function renderPolicyAndBanner() {
  const surface = activeSurface();
  const caps = evaluateRuntimeCapabilities(surface);
  const privacyTier = $("privacy-select").value;
  const transport = $("transport-select").value;

  const banner = $("runtime-banner");
  banner.className = `runtime-banner ${caps.isNative ? "ok" : "warn"}`;
  banner.textContent = caps.isNative
    ? `Native runtime (${surface}): Full Mixnet / I2P / Tor / Circle-Sealed FBP1 / MSCM1 & direct L1 signing unlocked.`
    : `Web runtime (${surface}): ${caps.warnings[0]}`;

  const policy = enforceRuntimePrivacyPolicy({
    surface,
    privacyTier,
    transport,
    action: "live_publish",
  });

  const policyBox = $("policy-status");
  const publishBtn = $("btn-publish");
  const chatPlatform = $("chat-platform-select");
  const chatHandle = $("chat-handle-input");

  // Auto-disable external chat handles on any non-public_clearnet tier
  const allowExternalChat = privacyTier === "public_clearnet";
  chatPlatform.disabled = !allowExternalChat;
  chatHandle.disabled = !allowExternalChat;
  if (!allowExternalChat) {
    chatPlatform.value = "none_mscm1_only";
  }

  if (policy.allowed) {
    policyBox.className = "policy-box allowed";
    policyBox.textContent =
      policy.effectiveAction === "export_bundle"
        ? "Offline .mclisting bundle mode active — zero network traffic."
        : `Live publish permitted in ${surface} for (${privacyTier} + ${transport}).`;
    publishBtn.disabled = false;
  } else {
    policyBox.className = "policy-box blocked";
    policyBox.textContent = `FAIL-CLOSED: ${policy.reason}`;
    publishBtn.disabled = true;
  }
}

function renderSafeSummary(container, text) {
  const blocks = parseSafeSummaryAst(text);
  for (const block of blocks) {
    if (block.type === "list") {
      const ul = document.createElement("ul");
      for (const runs of block.items) {
        const li = document.createElement("li");
        for (const r of runs) {
          li.appendChild(r.bold ? el("strong", "", r.text) : document.createTextNode(r.text));
        }
        ul.appendChild(li);
      }
      container.appendChild(ul);
    } else {
      const p = document.createElement("p");
      for (const r of block.runs) {
        p.appendChild(r.bold ? el("strong", "", r.text) : document.createTextNode(r.text));
      }
      container.appendChild(p);
    }
  }
}

function renderLivePreview() {
  const host = $("live-preview-card");
  clearNode(host);

  let priceDisplay = "Invalid atomic amount";
  try {
    priceDisplay = formatAtomicPrice($("price-input").value, 8, $("asset-select").value);
  } catch {
    // keep fallback
  }
  $("price-human").textContent = priceDisplay;

  const card = el("article", "listing-card");
  const cover = el("div", "card-cover");
  if (state.media.length > 0) {
    const first = state.media[0];
    if (first.mediaKind === "video") {
      const vid = document.createElement("video");
      vid.src = first.previewUrl;
      vid.muted = true;
      vid.playsInline = true;
      vid.controls = true;
      cover.appendChild(vid);
    } else {
      const img = document.createElement("img");
      img.src = first.previewUrl;
      img.alt = first.alt || "Cover preview";
      cover.appendChild(img);
    }
    cover.appendChild(el("span", "card-count-pill", `1 / ${state.media.length}`));
  } else {
    cover.appendChild(el("span", "hint", "Drop photos or short clips to preview"));
  }
  card.appendChild(cover);

  const body = el("div", "card-body");
  body.appendChild(el("h3", "card-title", $("title-input").value.trim() || "Untitled Mastercoin Listing"));
  body.appendChild(el("div", "card-price", priceDisplay));

  const chips = el("div", "chip-row");
  chips.appendChild(el("span", "badge ok", $("settlement-select").value));
  chips.appendChild(el("span", "badge lock", $("privacy-select").value));
  chips.appendChild(el("span", "badge", $("transport-select").value));
  if ($("dcan-input").value.trim()) {
    chips.appendChild(el("span", "badge ok", "DCAN v1 Provenance"));
  }
  body.appendChild(chips);

  const desc = el("div", "hint");
  renderSafeSummary(desc, $("summary-input").value || "Listing description preview.");
  body.appendChild(desc);

  card.appendChild(body);
  host.appendChild(card);
}

async function createAndStoreBundle(action) {
  const surface = activeSurface();
  const privacyTier = $("privacy-select").value;
  const transport = $("transport-select").value;
  const policy = enforceRuntimePrivacyPolicy({ surface, privacyTier, transport, action });
  if (!policy.allowed) {
    alert(policy.reason);
    return;
  }

  const isEncrypted = privacyTier === "circle_sealed_fbp1" || privacyTier === "direct_mscm1";
  const key = isEncrypted ? generateMediaKey() : undefined;
  const jitterMax = Number($("jitter-select").value) || 0;
  const nowSec = Math.floor(Date.now() / 1000);
  const coarseTimestampSec = jitterMax >= 3600 ? quantizeTimestamp(nowSec, 21600) : quantizeTimestamp(nowSec, 3600);
  const publishJitterSec = jitterMax > 0 ? createPublishJitterWindow(nowSec, Math.floor(jitterMax / 3), jitterMax).delaySec : 0;

  const tpl = LISTING_TEMPLATES[$("template-select").value] || LISTING_TEMPLATES.electronics;
  const specs = tpl.defaultSpecs.filter((s) => s.key && s.value);

  const bundle = await buildMclistingBundle({
    title: $("title-input").value.trim() || tpl.placeholderTitle,
    summary: $("summary-input").value.trim() || tpl.placeholderSummary,
    category: tpl.category,
    condition: $("condition-select").value,
    priceAtomic: $("price-input").value.trim(),
    assetSymbol: $("asset-select").value,
    settlementMode: $("settlement-select").value,
    zip3: $("zip3-input").value.trim(),
    dcanRecordRef: $("dcan-input").value.trim() || null,
    specs,
    privacyTier,
    transport: action === "export_bundle" ? "airgapped_bundle" : transport,
    paddingBucketBytes: isEncrypted ? Number($("bucket-select").value) : 0,
    coarseTimestampSec,
    publishJitterSec,
    mediaItems: state.media.map((m, idx) => ({
      bytes: m.bytes,
      mime: m.mime,
      alt: m.alt,
      role: idx === 0 ? "cover" : "gallery",
    })),
    encryptionKey: key,
    allowUnstrippedExif: privacyTier === "public_clearnet" && state.media.some((m) => m.mediaKind === "video"),
  });

  const share = buildChatShareSnippet(bundle, {
    platform: $("chat-platform-select").value,
    handle: $("chat-handle-input").value,
  });

  state.lastBundle = bundle;
  state.lastCircleKeyHex = key ? bytesToHex(key) : null;

  $("bundle-output-section").hidden = false;
  $("bundle-meta").textContent = `Schema: ${bundle.schema} · Bundle SHA-256: ${bundle.bundleSha256.slice(0, 16)}… · Media items: ${bundle.media_sha256s.length}`;
  $("share-snippet").textContent = share.snippetText;

  const keyBox = $("circle-key-box");
  if (state.lastCircleKeyHex) {
    keyBox.hidden = false;
    keyBox.textContent = `Circle / Private Decryption Key (share ONLY via MSCM1 / trusted circle): ${state.lastCircleKeyHex}`;
  } else {
    keyBox.hidden = true;
  }

  await addBundleToGallery(bundle, key);
}

async function addBundleToGallery(bundle, decryptionKey) {
  const verifyResult = await verifyMclistingBundle(bundle, {
    decryptionKey,
    requireExifFree: bundle.privacy?.tier !== "public_clearnet",
  });
  const mediaUrls = verifyResult.media.map((m) =>
    m.bytes ? URL.createObjectURL(new Blob([m.bytes], { type: m.mime })) : null
  );
  const shareSnippet = buildChatShareSnippet(bundle);
  state.galleryBundles.unshift({ bundle, verifyResult, shareSnippet, mediaUrls });
  $("gallery-count").textContent = String(state.galleryBundles.length);
  renderGalleryGrid();
}

function renderGalleryGrid() {
  const grid = $("gallery-grid");
  clearNode(grid);

  if (state.galleryBundles.length === 0) {
    grid.appendChild(el("p", "hint", "No listings in gallery yet. Create one in Listing Studio or import a .mclisting bundle."));
    return;
  }

  state.galleryBundles.forEach((entry) => {
    const { bundle, verifyResult, mediaUrls } = entry;
    const card = el("article", "listing-card");
    const cover = el("div", "card-cover");

    if (verifyResult.media.length > 0) {
      const first = verifyResult.media[0];
      const url = mediaUrls[0];
      if (first.locked || !url) {
        cover.appendChild(el("span", "badge lock", "Encrypted FBP1 / MSCM1 Gallery — Enter Circle Key"));
      } else if (first.mime.startsWith("video/")) {
        const vid = document.createElement("video");
        vid.src = url;
        vid.muted = true;
        vid.playsInline = true;
        vid.preload = "metadata";
        cover.appendChild(vid);
      } else {
        const img = document.createElement("img");
        img.src = url;
        img.alt = first.alt || bundle.listing.title;
        cover.appendChild(img);
      }
      cover.appendChild(el("span", "card-count-pill", `1 / ${verifyResult.media.length}`));
    } else {
      cover.appendChild(el("span", "hint", "Text-only listing"));
    }
    card.appendChild(cover);

    const body = el("div", "card-body");
    body.appendChild(el("h3", "card-title", bundle.listing.title));
    body.appendChild(
      el("div", "card-price", formatAtomicPrice(bundle.listing.priceAtomic, 8, bundle.listing.assetSymbol || "BTC"))
    );

    const chips = el("div", "chip-row");
    chips.appendChild(
      el(
        "span",
        verifyResult.ok ? "badge ok" : "badge warn",
        verifyResult.ok
          ? `SHA-256 Verified (${verifyResult.verifiedMediaCount})`
          : "Verification Failed"
      )
    );
    chips.appendChild(el("span", "badge", bundle.listing.settlementMode));
    chips.appendChild(el("span", "badge lock", bundle.privacy.tier));
    body.appendChild(chips);

    const openBtn = el("button", "btn-primary", "Inspect Gallery & Details");
    openBtn.type = "button";
    openBtn.addEventListener("click", () => openLightbox(entry, 0));
    body.appendChild(openBtn);

    card.appendChild(body);
    grid.appendChild(card);
  });
}

function openLightbox(entry, mediaIdx) {
  state.lightboxItem = entry;
  state.lightboxMediaIdx = mediaIdx;
  const dialog = $("lightbox-dialog");
  renderLightbox();
  if (!dialog.open) dialog.showModal();
}

function renderLightbox() {
  const entry = state.lightboxItem;
  if (!entry) return;
  const { bundle, verifyResult, mediaUrls, shareSnippet } = entry;
  $("lightbox-title").textContent = `${bundle.listing.title} · ${shareSnippet.verifyCode}`;

  const stage = $("lightbox-stage");
  clearNode(stage);
  const current = verifyResult.media[state.lightboxMediaIdx];
  const url = mediaUrls[state.lightboxMediaIdx];

  if (!current) {
    stage.appendChild(el("p", "hint", "No media attached to this listing."));
  } else if (current.locked || !url) {
    stage.appendChild(el("span", "badge lock", "Encrypted Media Blob — SHA-256 Ciphertext Verified. Enter Circle Key to decrypt."));
  } else if (current.mime.startsWith("video/")) {
    const vid = document.createElement("video");
    vid.src = url;
    vid.controls = true;
    vid.playsInline = true;
    stage.appendChild(vid);
  } else {
    const img = document.createElement("img");
    img.src = url;
    img.alt = current.alt || bundle.listing.title;
    stage.appendChild(img);
  }

  const thumbs = $("lightbox-thumbs");
  clearNode(thumbs);
  verifyResult.media.forEach((m, idx) => {
    const btn = el("button", `lightbox-thumb${idx === state.lightboxMediaIdx ? " active" : ""}`);
    btn.type = "button";
    btn.addEventListener("click", () => {
      state.lightboxMediaIdx = idx;
      renderLightbox();
    });
    if (mediaUrls[idx] && !m.mime.startsWith("video/")) {
      const img = document.createElement("img");
      img.src = mediaUrls[idx];
      img.alt = m.alt || `Thumb ${idx + 1}`;
      btn.appendChild(img);
    } else {
      btn.textContent = m.locked ? "LOCK" : m.mime.startsWith("video/") ? "VID" : `#${idx + 1}`;
    }
    thumbs.appendChild(btn);
  });

  const meta = $("lightbox-meta");
  clearNode(meta);
  meta.appendChild(
    el("p", "hint", `Bundle SHA-256: ${bundle.bundleSha256} · Verify Code: ${shareSnippet.verifyCode}`)
  );
  renderSafeSummary(meta, bundle.listing.summary);
  renderLightboxWalletGate();
}

function renderLightboxWalletGate() {
  const entry = state.lightboxItem;
  if (!entry) return;
  const walletType = $("lightbox-wallet-select").value;
  const statusEl = $("lightbox-wallet-status");
  const uriEl = $("lightbox-draft-uri");
  try {
    const handoff = buildWalletCheckoutHandoff(entry.bundle, { walletType });
    uriEl.textContent = handoff.draftUri;
    if (handoff.allowedToSignDirectly) {
      statusEl.className = "policy-box allowed";
      statusEl.textContent = `READY: '${handoff.walletType}' can safely sign this transaction (${handoff.verifyCode}).`;
    } else {
      statusEl.className = "policy-box blocked";
      statusEl.textContent =
        `WALLET CUT OFF ('${handoff.walletType}'): ${handoff.blockedReasons.join(" | ")}. ` +
        `Hand off the .mclisting bundle or draft URI to '${handoff.targetWallet}' or 'mastercoin_desktop'.`;
    }
  } catch (err) {
    statusEl.className = "policy-box blocked";
    statusEl.textContent = `BLOCKED: ${err.message}`;
    uriEl.textContent = "";
  }
}

function applyTemplate(templateId) {
  const tpl = LISTING_TEMPLATES[templateId];
  if (!tpl) return;
  $("title-input").value = tpl.placeholderTitle;
  $("summary-input").value = tpl.placeholderSummary;
  $("condition-select").value = tpl.condition;
  $("settlement-select").value = tpl.settlementMode;
  renderLivePreview();
}

function init() {
  applyTemplate("electronics");
  renderPolicyAndBanner();
  wireRedactionCanvas();

  $("tab-studio").addEventListener("click", () => {
    $("view-studio").hidden = false;
    $("view-gallery").hidden = true;
    $("tab-studio").classList.add("active");
    $("tab-gallery").classList.remove("active");
  });
  $("tab-gallery").addEventListener("click", () => {
    $("view-studio").hidden = true;
    $("view-gallery").hidden = false;
    $("tab-gallery").classList.add("active");
    $("tab-studio").classList.remove("active");
    renderGalleryGrid();
  });

  $("apply-template").addEventListener("click", () => applyTemplate($("template-select").value));

  for (const id of ["title-input", "price-input", "asset-select", "settlement-select", "condition-select", "dcan-input", "summary-input"]) {
    $(id).addEventListener("input", renderLivePreview);
  }
  for (const id of ["surface-select", "privacy-select", "transport-select"]) {
    $(id).addEventListener("change", () => {
      renderPolicyAndBanner();
      renderLivePreview();
    });
  }

  const dz = $("dropzone");
  const fileInput = $("file-input");
  dz.addEventListener("click", () => fileInput.click());
  dz.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter" || ev.key === " ") {
      ev.preventDefault();
      fileInput.click();
    }
  });
  dz.addEventListener("dragover", (ev) => {
    ev.preventDefault();
    dz.classList.add("dragover");
  });
  dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
  dz.addEventListener("drop", (ev) => {
    ev.preventDefault();
    dz.classList.remove("dragover");
    handleFiles(ev.dataTransfer?.files);
  });
  fileInput.addEventListener("change", () => {
    handleFiles(fileInput.files);
    fileInput.value = "";
  });

  $("btn-publish").addEventListener("click", () =>
    createAndStoreBundle("live_publish").catch((e) => alert(e.message))
  );
  $("btn-export-bundle").addEventListener("click", () =>
    createAndStoreBundle("export_bundle").catch((e) => alert(e.message))
  );

  $("btn-copy-snippet").addEventListener("click", () => {
    navigator.clipboard?.writeText($("share-snippet").textContent || "");
  });
  $("btn-download-bundle").addEventListener("click", () => {
    if (!state.lastBundle) return;
    const blob = new Blob([JSON.stringify(state.lastBundle, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `listing-${state.lastBundle.bundleSha256.slice(0, 12)}.mclisting`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 2000);
  });

  $("import-bundle-input").addEventListener("change", async (ev) => {
    const file = ev.target.files?.[0];
    if (!file) return;
    try {
      const parsed = JSON.parse(await file.text());
      await addBundleToGallery(parsed);
      $("tab-gallery").click();
    } catch (err) {
      alert(`Failed to import .mclisting bundle: ${err.message}`);
    }
    ev.target.value = "";
  });

  $("btn-unlock-circle").addEventListener("click", async () => {
    const hex = $("circle-key-input").value.trim();
    if (!/^[0-9a-fA-F]{64}$/.test(hex)) {
      alert("Enter a 64-character hex Circle Key.");
      return;
    }
    const keyBytes = hexToBytes(hex);
    for (const entry of state.galleryBundles) {
      const res = await verifyMclistingBundle(entry.bundle, { decryptionKey: keyBytes });
      if (res.decryptedCount > 0) {
        entry.mediaUrls.forEach((u) => u && URL.revokeObjectURL(u));
        entry.verifyResult = res;
        entry.mediaUrls = res.media.map((m) =>
          m.bytes ? URL.createObjectURL(new Blob([m.bytes], { type: m.mime })) : null
        );
      }
    }
    renderGalleryGrid();
  });

  $("lightbox-wallet-select").addEventListener("change", renderLightboxWalletGate);
  $("btn-copy-draft-uri").addEventListener("click", () => {
    navigator.clipboard?.writeText($("lightbox-draft-uri").textContent || "");
  });

  $("lightbox-close").addEventListener("click", () => $("lightbox-dialog").close());
  window.addEventListener("keydown", (ev) => {
    const dialog = $("lightbox-dialog");
    if (!dialog.open || !state.lightboxItem) return;
    const len = state.lightboxItem.verifyResult.media.length;
    if (len === 0) return;
    if (ev.key === "ArrowRight") {
      state.lightboxMediaIdx = (state.lightboxMediaIdx + 1) % len;
      renderLightbox();
    } else if (ev.key === "ArrowLeft") {
      state.lightboxMediaIdx = (state.lightboxMediaIdx - 1 + len) % len;
      renderLightbox();
    }
  });
}

init();
