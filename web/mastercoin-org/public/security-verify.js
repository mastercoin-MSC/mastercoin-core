/* Security page enhancements:
 * 1. Click-to-copy OpenPGP fingerprints (.key-fpr)
 * 2. Universal Local Proof Verifier (#local-verifier) powered by MastercoinCryptoVerify
 * Strict CSP safe: zero inline styles, zero innerHTML, zero external requests.
 */
(function () {
  "use strict";

  var OFFICIAL_KEYS = [
    { url: "/pgp-updates.asc", label: "/pgp-updates.asc (Updates & Awards)" },
    { url: "/pgp-release.asc", label: "/pgp-release.asc (Releases & Security)" }
  ];

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = text;
    return node;
  }

  function clearNode(node) {
    while (node && node.firstChild) node.removeChild(node.firstChild);
  }

  function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text).catch(function () {
        return fallbackCopy(text);
      });
    }
    return Promise.resolve(fallbackCopy(text));
  }

  function fallbackCopy(text) {
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.className = "sr-copy-buf";
    ta.setAttribute("readonly", "");
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand("copy");
    } catch (e) {
      // ignore
    }
    document.body.removeChild(ta);
  }

  function initFingerprintCopy() {
    var nodes = document.querySelectorAll(".key-fpr");
    nodes.forEach(function (node) {
      var raw = (node.textContent || "").trim().replace(/\s+/g, " ");
      var compact = raw.replace(/\s+/g, "");
      if (!compact) return;

      clearNode(node);
      var textSpan = el("span", "key-fpr-text", raw);
      var badge = el("span", "key-fpr-badge", "Copy");
      node.appendChild(textSpan);
      node.appendChild(badge);
      node.setAttribute("role", "button");
      node.setAttribute("tabindex", "0");
      node.setAttribute("title", "Click to copy fingerprint");
      node.setAttribute("aria-label", "Copy OpenPGP fingerprint " + compact);

      var timer = null;
      function handleCopy() {
        copyText(compact).then(function () {
          node.classList.add("is-copied");
          badge.textContent = "Copied ✓";
          if (timer) window.clearTimeout(timer);
          timer = window.setTimeout(function () {
            node.classList.remove("is-copied");
            badge.textContent = "Copy";
          }, 2000);
        });
      }

      node.addEventListener("click", handleCopy);
      node.addEventListener("keydown", function (ev) {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          handleCopy();
        }
      });
    });
  }

  function renderCard(container, status, title, pillText, detail, codeText) {
    var cls = status === true ? "lv-card lv-card-ok" : status === false ? "lv-card lv-card-err" : "lv-card lv-card-pending";
    var pillCls = status === true ? "lv-pill lv-pill-ok" : status === false ? "lv-pill lv-pill-err" : "lv-pill lv-pill-pending";
    var card = el("article", cls);
    var head = el("div", "lv-card-head");
    head.appendChild(el("span", "lv-card-title", title));
    head.appendChild(el("span", pillCls, pillText));
    card.appendChild(head);
    if (detail) card.appendChild(el("p", "lv-detail", detail));
    if (codeText) card.appendChild(el("code", "lv-code", codeText));
    container.appendChild(card);
    return card;
  }

  function appendMerkleDetails(card, trace, cryptoLib) {
    var paths = trace.btcPaths && trace.btcPaths.length > 0 ? trace.btcPaths : trace.attestedPaths || [];
    if (!paths.length) return;
    var p = paths[0];
    var details = el("details", "lv-merkle-details");
    var label =
      "Inspect OpenTimestamps Merkle path (" +
      p.steps.length +
      " hop" +
      (p.steps.length === 1 ? "" : "s") +
      (p.kind === "bitcoin" && p.height !== null ? " · BTC #" + p.height.toLocaleString("en-US") : "") +
      ")";
    details.appendChild(el("summary", "", label));
    var list = el("ol", "lv-merkle-steps");
    p.steps.forEach(function (st) {
      var li = el("li", "lv-merkle-step");
      var idxStr = String(st.index);
      if (idxStr.length < 2) idxStr = "0" + idxStr;
      li.appendChild(el("span", "lv-step-muted", "#" + idxStr));
      var opCls = "lv-op";
      if (st.op === "APPEND") opCls += " lv-op-append";
      else if (st.op === "PREPEND") opCls += " lv-op-prepend";
      li.appendChild(el("span", opCls, st.op));
      if (st.operandHex) {
        var opCode = el("span", "", cryptoLib.shortHex(st.operandHex, 8, 6));
        opCode.title = st.operandHex;
        li.appendChild(opCode);
      }
      li.appendChild(el("span", "lv-step-muted", "→"));
      var digCode = el("span", "", cryptoLib.shortHex(st.digestHex, 8, 6));
      digCode.title = st.digestHex;
      li.appendChild(digCode);
      li.appendChild(el("span", "lv-step-muted", "(" + st.outputLen + " B)"));
      list.appendChild(li);
    });
    details.appendChild(list);
    card.appendChild(details);
  }

  function initLocalVerifier() {
    var root = document.getElementById("local-verifier");
    var drop = document.getElementById("lv-dropzone");
    var multiInput = document.getElementById("lv-drop-input");
    var targetInput = document.getElementById("lv-file-target");
    var proofInput = document.getElementById("lv-file-proof");
    var keyInput = document.getElementById("lv-file-key");
    var targetName = document.getElementById("lv-name-target");
    var proofName = document.getElementById("lv-name-proof");
    var keyName = document.getElementById("lv-name-key");
    var verifyBtn = document.getElementById("lv-verify-btn");
    var clearBtn = document.getElementById("lv-clear-btn");
    var presetAwardBtn = document.getElementById("lv-preset-award");
    var presetUpdBtn = document.getElementById("lv-preset-updates");
    var results = document.getElementById("lv-results");
    if (!root || !results) return;

    var selected = {
      target: null,
      proof: null,
      key: null
    };

    function updateFileLabels() {
      if (targetName) targetName.textContent = selected.target ? selected.target.name + " (" + selected.target.size.toLocaleString("en-US") + " B)" : "No file selected";
      if (proofName) proofName.textContent = selected.proof ? selected.proof.name + " (" + selected.proof.size.toLocaleString("en-US") + " B)" : "No .asc or .ots selected";
      if (keyName) keyName.textContent = selected.key ? selected.key.name : "Auto-tries official /pgp-updates.asc & /pgp-release.asc";
    }

    function routeDroppedFiles(fileList) {
      var files = Array.prototype.slice.call(fileList || []);
      files.forEach(function (f) {
        var lower = (f.name || "").toLowerCase();
        if (lower.endsWith(".ots")) {
          selected.proof = f;
        } else if (lower.endsWith(".asc") || lower.endsWith(".sig")) {
          if (lower.indexOf("pgp") >= 0 && lower.indexOf(".json") < 0 && lower.indexOf(".md") < 0 && lower.indexOf("sums") < 0) {
            selected.key = f;
          } else {
            selected.proof = f;
          }
        } else {
          selected.target = f;
        }
      });
      updateFileLabels();
    }

    async function verifyBundle(opts) {
      var cryptoLib = window.MastercoinCryptoVerify;
      clearNode(results);
      results.hidden = false;

      if (!cryptoLib) {
        renderCard(results, false, "Verifier module unavailable", "Error", "Failed to load /crypto-verify.js.");
        return;
      }

      var targetBytes = opts.targetBytes;
      var targetLabel = opts.targetLabel;
      var shaHex = cryptoLib.toHex(await cryptoLib.sha256Bytes(targetBytes));
      renderCard(
        results,
        true,
        "Target File SHA-256",
        targetBytes.length.toLocaleString("en-US") + " B",
        "Computed locally in-browser for " + targetLabel + " (zero bytes uploaded).",
        shaHex
      );

      if (opts.sigText !== undefined && opts.sigText !== null) {
        var keysToTry = opts.keys || [];
        var lastRes = null;
        var matchedSource = "";
        var okRes = null;
        for (var i = 0; i < keysToTry.length; i++) {
          var res = await cryptoLib.verifyDetachedPgp(targetBytes, opts.sigText, keysToTry[i].armor);
          if (res.ok) {
            okRes = res;
            matchedSource = keysToTry[i].label;
            break;
          }
          lastRes = res;
        }
        if (okRes) {
          var shortFpr = okRes.fingerprint.slice(0, 4) + "…" + okRes.fingerprint.slice(-4);
          renderCard(
            results,
            true,
            "OpenPGP Ed25519 Detached Signature",
            "✓ Valid (" + shortFpr + ")",
            "Verified " +
              okRes.hashAlgo +
              " (" +
              okRes.sigTypeName +
              ") signature against " +
              matchedSource +
              " · Signed " +
              (okRes.createdIso || "unknown time") +
              " · Key ID " +
              okRes.keyId +
              (okRes.userId ? " · " + okRes.userId : "") +
              ".",
            okRes.fingerprintFormatted
          );
        } else {
          renderCard(
            results,
            false,
            "OpenPGP Ed25519 Detached Signature",
            "✕ Verification Failed",
            (lastRes && lastRes.error) || "Signature did not verify against any supplied public key."
          );
        }
      }

      if (opts.otsBytes) {
        var trace = await cryptoLib.traceOtsProof(opts.otsBytes, shaHex);
        if (!trace.ok) {
          renderCard(
            results,
            false,
            "OpenTimestamps Merkle Proof",
            "✕ Verification Failed",
            trace.error || "Invalid OTS proof."
          );
        } else if (trace.btcHeight !== null && trace.merkleRootHex) {
          var heightOk = !opts.expectedHeight || trace.btcHeight === opts.expectedHeight;
          var rootOk = !opts.expectedMerkle || trace.merkleRootHex === opts.expectedMerkle;
          var okOts = heightOk && rootOk;
          var card = renderCard(
            results,
            okOts,
            "OpenTimestamps Merkle Proof",
            okOts
              ? "✓ BTC #" + trace.btcHeight.toLocaleString("en-US")
              : "✕ Header mismatch",
            "Replayed " +
              trace.totalOps +
              " Merkle operations (" +
              trace.byteLength.toLocaleString("en-US") +
              " B) across " +
              trace.btcPaths.length +
              " Bitcoin-attested path" +
              (trace.btcPaths.length === 1 ? "" : "s") +
              (trace.pendingPaths.length
                ? " and " + trace.pendingPaths.length + " calendar receipt(s)"
                : "") +
              ". Byte-reversed Merkle root:",
            trace.merkleRootHex
          );
          appendMerkleDetails(card, trace, cryptoLib);
        } else {
          var pendingCard = renderCard(
            results,
            null,
            "OpenTimestamps Merkle Proof",
            "Pending Bitcoin block",
            "Valid OTS v1 proof matching file SHA-256 with " + trace.pendingPaths.length + " calendar receipt(s), awaiting Bitcoin header attestation.",
            trace.fileDigestHex
          );
          appendMerkleDetails(pendingCard, trace, cryptoLib);
        }
      }
    }

    async function loadOfficialKeys() {
      var loaded = [];
      for (var i = 0; i < OFFICIAL_KEYS.length; i++) {
        var resp = await fetch(OFFICIAL_KEYS[i].url, { cache: "no-store" });
        if (resp.ok) {
          loaded.push({ label: OFFICIAL_KEYS[i].label, armor: await resp.text() });
        }
      }
      return loaded;
    }

    async function runLocalFiles() {
      clearNode(results);
      results.hidden = false;
      if (!selected.target || !selected.proof) {
        renderCard(
          results,
          false,
          "Select both files",
          "Missing input",
          "Choose a target file and either a detached .asc OpenPGP signature or an .ots OpenTimestamps proof."
        );
        return;
      }
      renderCard(results, null, "Verifying locally…", "Working", "Reading local files in memory without leaving your browser.");

      try {
        var targetBytes = new Uint8Array(await selected.target.arrayBuffer());
        var proofLower = (selected.proof.name || "").toLowerCase();
        var proofBytes = new Uint8Array(await selected.proof.arrayBuffer());
        var looksLikeOts =
          proofLower.endsWith(".ots") ||
          (proofBytes.length >= 16 && proofBytes[0] === 0x00 && proofBytes[1] === 0x4f && proofBytes[2] === 0x70);

        if (looksLikeOts) {
          await verifyBundle({
            targetBytes: targetBytes,
            targetLabel: selected.target.name,
            otsBytes: proofBytes
          });
        } else {
          var sigText = window.MastercoinCryptoVerify.decodeUtf8(proofBytes);
          var keys;
          if (selected.key) {
            keys = [{ label: selected.key.name + " (custom key)", armor: await selected.key.text() }];
          } else {
            keys = await loadOfficialKeys();
          }
          await verifyBundle({
            targetBytes: targetBytes,
            targetLabel: selected.target.name,
            sigText: sigText,
            keys: keys
          });
        }
      } catch (err) {
        clearNode(results);
        renderCard(results, false, "Verification error", "Error", String((err && err.message) || err));
      }
    }

    async function runPresetAward() {
      clearNode(results);
      results.hidden = false;
      renderCard(results, null, "Loading Award 2027-001 artifacts…", "Fetching 'self'", "Fetching canonical JSON, detached .asc, .ots proof, and /pgp-updates.asc from this origin.");
      try {
        var resps = await Promise.all([
          fetch("/contributors/awards/2027-001-alexis/alexis-award-record.json", { cache: "no-store" }),
          fetch("/contributors/awards/2027-001-alexis/alexis-award-record.json.asc", { cache: "no-store" }),
          fetch("/contributors/awards/2027-001-alexis/alexis-award-record.json.ots", { cache: "no-store" }),
          fetch("/pgp-updates.asc", { cache: "no-store" })
        ]);
        resps.forEach(function (r, idx) {
          if (!r.ok) throw new Error("Preset fetch #" + (idx + 1) + " failed (HTTP " + r.status + ")");
        });
        await verifyBundle({
          targetBytes: new Uint8Array(await resps[0].arrayBuffer()),
          targetLabel: "alexis-award-record.json (Award 2027-001)",
          sigText: await resps[1].text(),
          otsBytes: new Uint8Array(await resps[2].arrayBuffer()),
          keys: [{ label: "/pgp-updates.asc (Updates & Awards)", armor: await resps[3].text() }],
          expectedHeight: 982651,
          expectedMerkle: "95e24ef4ff2889bff016d2159ea58c6437e92ca96a910a16f3791ce3395efecb"
        });
      } catch (err) {
        clearNode(results);
        renderCard(results, false, "Preset load failed", "Error", String((err && err.message) || err));
      }
    }

    async function runPresetUpdates() {
      clearNode(results);
      results.hidden = false;
      renderCard(results, null, "Loading Updates #002 artifacts…", "Fetching 'self'", "Fetching 002-phases-0-2-complete.md, .asc signature, and /pgp-updates.asc from this origin.");
      try {
        var resps = await Promise.all([
          fetch("/updates/002-phases-0-2-complete.md", { cache: "no-store" }),
          fetch("/updates/002-phases-0-2-complete.asc", { cache: "no-store" }),
          fetch("/pgp-updates.asc", { cache: "no-store" })
        ]);
        resps.forEach(function (r, idx) {
          if (!r.ok) throw new Error("Preset fetch #" + (idx + 1) + " failed (HTTP " + r.status + ")");
        });
        await verifyBundle({
          targetBytes: new Uint8Array(await resps[0].arrayBuffer()),
          targetLabel: "002-phases-0-2-complete.md (Updates #002)",
          sigText: await resps[1].text(),
          keys: [{ label: "/pgp-updates.asc (Updates & Awards)", armor: await resps[2].text() }]
        });
      } catch (err) {
        clearNode(results);
        renderCard(results, false, "Preset load failed", "Error", String((err && err.message) || err));
      }
    }

    if (drop && multiInput) {
      drop.addEventListener("click", function () { multiInput.click(); });
      drop.addEventListener("keydown", function (ev) {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          multiInput.click();
        }
      });
      multiInput.addEventListener("change", function () {
        routeDroppedFiles(multiInput.files);
        multiInput.value = "";
      });
      ["dragenter", "dragover"].forEach(function (name) {
        drop.addEventListener(name, function (ev) {
          ev.preventDefault();
          drop.classList.add("is-dragover");
        });
      });
      ["dragleave", "drop"].forEach(function (name) {
        drop.addEventListener(name, function (ev) {
          ev.preventDefault();
          drop.classList.remove("is-dragover");
        });
      });
      drop.addEventListener("drop", function (ev) {
        routeDroppedFiles(ev.dataTransfer && ev.dataTransfer.files);
      });
    }

    if (targetInput) {
      targetInput.addEventListener("change", function () {
        selected.target = targetInput.files && targetInput.files[0] ? targetInput.files[0] : null;
        updateFileLabels();
      });
    }
    if (proofInput) {
      proofInput.addEventListener("change", function () {
        selected.proof = proofInput.files && proofInput.files[0] ? proofInput.files[0] : null;
        updateFileLabels();
      });
    }
    if (keyInput) {
      keyInput.addEventListener("change", function () {
        selected.key = keyInput.files && keyInput.files[0] ? keyInput.files[0] : null;
        updateFileLabels();
      });
    }
    if (verifyBtn) verifyBtn.addEventListener("click", runLocalFiles);
    if (clearBtn) {
      clearBtn.addEventListener("click", function () {
        selected.target = null;
        selected.proof = null;
        selected.key = null;
        if (targetInput) targetInput.value = "";
        if (proofInput) proofInput.value = "";
        if (keyInput) keyInput.value = "";
        updateFileLabels();
        clearNode(results);
        results.hidden = true;
      });
    }
    if (presetAwardBtn) presetAwardBtn.addEventListener("click", runPresetAward);
    if (presetUpdBtn) presetUpdBtn.addEventListener("click", runPresetUpdates);

    updateFileLabels();
  }

  function init() {
    initFingerprintCopy();
    initLocalVerifier();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
