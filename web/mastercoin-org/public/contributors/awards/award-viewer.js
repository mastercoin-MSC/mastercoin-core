/* Client-side Mastercoin Record, RFC 4880 Ed25519 & OpenTimestamps v1 verifier.
 * Strict CSP safe: zero inline styles, zero innerHTML, zero external requests.
 * Fetches only relative 'self' artifacts and verifies everything locally via MastercoinCryptoVerify.
 */
(function () {
  "use strict";

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = text;
    return node;
  }

  function setPill(id, ok, text) {
    var node = document.getElementById(id);
    if (!node) return;
    node.textContent = text;
    node.className =
      "verify-pill " +
      (ok === true ? "verify-pill-ok" : ok === false ? "verify-pill-err" : "verify-pill-pending");
  }

  function setText(id, text) {
    var node = document.getElementById(id);
    if (node) node.textContent = text;
  }

  function clearNode(node) {
    while (node && node.firstChild) node.removeChild(node.firstChild);
  }

  function opClass(op) {
    if (op === "APPEND") return "merkle-op merkle-op-append";
    if (op === "PREPEND") return "merkle-op merkle-op-prepend";
    return "merkle-op merkle-op-hash";
  }

  function renderMerkleExplorer(trace, cryptoLib) {
    var explorer = document.getElementById("merkle-explorer");
    var summary = document.getElementById("merkle-explorer-summary");
    var meta = document.getElementById("merkle-meta");
    var leafBox = document.getElementById("merkle-leaf");
    var stepsList = document.getElementById("merkle-steps");
    var rootBox = document.getElementById("merkle-root-box");
    if (!explorer || !summary || !meta || !leafBox || !stepsList || !rootBox) return;

    var paths = trace.btcPaths && trace.btcPaths.length > 0 ? trace.btcPaths : trace.attestedPaths || [];
    if (!paths.length) {
      explorer.hidden = true;
      return;
    }

    function drawPath(index) {
      var pathObj = paths[index];
      clearNode(meta);
      clearNode(leafBox);
      clearNode(stepsList);
      clearNode(rootBox);

      var infoText =
        pathObj.steps.length +
        " Merkle hop" +
        (pathObj.steps.length === 1 ? "" : "s") +
        (pathObj.kind === "bitcoin" && pathObj.height !== null
          ? " · Attested in Bitcoin #" + pathObj.height.toLocaleString("en-US")
          : pathObj.kind === "pending"
            ? " · Pending calendar receipt"
            : "");
      meta.appendChild(el("span", "", infoText));

      if (paths.length > 1) {
        var tabs = el("div", "merkle-path-tabs");
        paths.forEach(function (p, idx) {
          var label =
            p.kind === "bitcoin"
              ? "BTC Path " + (idx + 1) + " (" + p.steps.length + " ops)"
              : "Path " + (idx + 1) + " (" + p.steps.length + " ops)";
          var btn = el(
            "button",
            "merkle-path-btn" + (idx === index ? " is-active" : ""),
            label
          );
          btn.type = "button";
          btn.setAttribute("aria-pressed", idx === index ? "true" : "false");
          btn.addEventListener("click", function () { drawPath(idx); });
          tabs.appendChild(btn);
        });
        meta.appendChild(tabs);
      }

      leafBox.className = "merkle-anchor-card";
      leafBox.appendChild(el("span", "merkle-anchor-label", "Leaf · Record SHA-256 (32 B)"));
      leafBox.appendChild(el("code", "merkle-anchor-hex", trace.fileDigestHex));

      pathObj.steps.forEach(function (st) {
        var li = el("li", "merkle-step");
        var details = el("details", "merkle-step-details");
        var sum = el("summary", "");
        var num = String(st.index);
        if (num.length < 2) num = "0" + num;
        sum.appendChild(el("span", "merkle-step-idx", "#" + num));
        sum.appendChild(el("span", opClass(st.op), st.op));

        if (st.operandHex) {
          var opSpan = el("code", "merkle-step-val", cryptoLib.shortHex(st.operandHex, 8, 6));
          opSpan.title = st.operandHex;
          sum.appendChild(opSpan);
        }

        sum.appendChild(el("span", "merkle-step-arrow", "→"));
        var digSpan = el("code", "merkle-step-val", cryptoLib.shortHex(st.digestHex, 8, 6));
        digSpan.title = st.digestHex;
        sum.appendChild(digSpan);
        sum.appendChild(el("span", "merkle-step-size", st.outputLen + " B"));
        details.appendChild(sum);

        var full = el("div", "merkle-step-full");
        if (st.operandHex) {
          var opRow = el("div", "");
          opRow.appendChild(el("strong", "", st.op + " operand (" + st.operandHex.length / 2 + " B): "));
          opRow.appendChild(document.createTextNode(st.operandHex));
          full.appendChild(opRow);
        }
        var outRow = el("div", "");
        outRow.appendChild(el("strong", "", "Result (" + st.outputLen + " B): "));
        outRow.appendChild(document.createTextNode(st.digestHex));
        full.appendChild(outRow);
        details.appendChild(full);

        li.appendChild(details);
        stepsList.appendChild(li);
      });

      var isBtc = pathObj.kind === "bitcoin" && pathObj.merkleRootHex;
      rootBox.className = "merkle-anchor-card" + (isBtc ? " is-root" : "");
      rootBox.appendChild(
        el(
          "span",
          "merkle-anchor-label",
          isBtc
            ? "Bitcoin Block #" + pathObj.height.toLocaleString("en-US") + " Merkle Root (byte-reversed)"
            : pathObj.kind === "pending"
              ? "Pending Calendar Commitment"
              : "Final Attested Digest"
        )
      );
      rootBox.appendChild(
        el("code", "merkle-anchor-hex", isBtc ? pathObj.merkleRootHex : pathObj.rawDigestHex)
      );

      summary.textContent =
        "Explore OpenTimestamps Merkle path (" +
        pathObj.steps.length +
        " hop" +
        (pathObj.steps.length === 1 ? "" : "s") +
        (isBtc ? " · BTC #" + pathObj.height.toLocaleString("en-US") : "") +
        ")";
    }

    drawPath(0);
    explorer.hidden = false;
  }

  async function runVerification() {
    var panel = document.getElementById("verify-panel");
    if (!panel) return;
    var cryptoLib = window.MastercoinCryptoVerify;
    var recordUrl = panel.getAttribute("data-record");
    var otsUrl = panel.getAttribute("data-ots");
    var sigUrl = panel.getAttribute("data-sig");
    var pubkeyUrl = panel.getAttribute("data-pubkey");
    var expectedSha = (panel.getAttribute("data-expected-sha") || "").toLowerCase();
    var expectedHeight = Number(panel.getAttribute("data-expected-height") || "0");
    var expectedMerkle = (panel.getAttribute("data-expected-merkle") || "").toLowerCase();
    var expectedFpr = (panel.getAttribute("data-expected-fpr") || "").toUpperCase().replace(/\s+/g, "");

    if (!cryptoLib) {
      setPill("verify-sha-status", false, "Verifier module missing");
      setPill("verify-ots-status", false, "Verifier module missing");
      setPill("verify-pgp-status", false, "Verifier module missing");
      return;
    }

    if (!window.crypto || !window.crypto.subtle) {
      setPill("verify-sha-status", false, "Web Crypto unavailable");
      setPill("verify-ots-status", false, "Web Crypto unavailable");
      setPill("verify-pgp-status", false, "Web Crypto unavailable");
      return;
    }

    setPill("verify-sha-status", null, "Hashing locally…");
    setPill("verify-ots-status", null, "Walking OTS tree…");
    if (sigUrl && pubkeyUrl) setPill("verify-pgp-status", null, "Checking Ed25519…");

    var recBuf;
    var computedSha;
    try {
      var recResp = await fetch(recordUrl, { cache: "no-store" });
      if (!recResp.ok) throw new Error("HTTP " + recResp.status);
      recBuf = new Uint8Array(await recResp.arrayBuffer());
      computedSha = cryptoLib.toHex(await cryptoLib.sha256Bytes(recBuf));
      setText("verify-sha-val", computedSha);
      if (computedSha === expectedSha) {
        setPill("verify-sha-status", true, "✓ Verified match");
      } else {
        setPill("verify-sha-status", false, "✕ SHA-256 mismatch");
      }
      var rawPre = document.getElementById("raw-json-pre");
      if (rawPre) {
        try {
          var parsed = JSON.parse(cryptoLib.decodeUtf8(recBuf));
          rawPre.textContent = JSON.stringify(parsed, null, 2);
        } catch (e) {
          rawPre.textContent = cryptoLib.decodeUtf8(recBuf);
        }
      }
    } catch (err) {
      setPill("verify-sha-status", false, "✕ Load error");
      setText("verify-sha-val", String((err && err.message) || err));
      setPill("verify-ots-status", false, "Skipped");
      setPill("verify-pgp-status", false, "Skipped");
      return;
    }

    var otsPromise = (async function () {
      try {
        var otsResp = await fetch(otsUrl, { cache: "no-store" });
        if (!otsResp.ok) throw new Error("HTTP " + otsResp.status);
        var otsBuf = new Uint8Array(await otsResp.arrayBuffer());
        var trace = await cryptoLib.traceOtsProof(otsBuf, computedSha);
        if (!trace.ok) {
          setPill("verify-ots-status", false, "✕ OTS verify failed");
          setText("verify-ots-detail", trace.error || "Invalid OTS proof.");
          var expErr = document.getElementById("merkle-explorer");
          if (expErr) expErr.hidden = true;
          return;
        }
        var btcPaths = trace.btcPaths || [];
        var pendingPaths = trace.pendingPaths || [];
        var matched = btcPaths.filter(function (p) {
          return (!expectedHeight || p.height === expectedHeight) &&
            (!expectedMerkle || p.merkleRootHex === expectedMerkle);
        });
        if (matched.length > 0) {
          var h = matched[0].height;
          var merkleDisplay = matched[0].merkleRootHex;
          setPill("verify-ots-status", true, "✓ Confirmed in BTC #" + h.toLocaleString("en-US"));
          setText("verify-merkle-root", merkleDisplay);
          setText(
            "verify-ots-detail",
            "Replayed " +
              trace.totalOps +
              " OpenTimestamps Merkle operations (" +
              otsBuf.length.toLocaleString("en-US") +
              " bytes) across " +
              matched.length +
              " Bitcoin-attested path" +
              (matched.length === 1 ? "" : "s") +
              (pendingPaths.length
                ? " (" + pendingPaths.length + " calendar receipt" + (pendingPaths.length === 1 ? "" : "s") + ")"
                : "") +
              ". Byte-reversed root matches block header #" +
              h.toLocaleString("en-US") +
              "."
          );
          renderMerkleExplorer(trace, cryptoLib);
        } else if (btcPaths.length > 0) {
          setPill("verify-ots-status", false, "✕ Header root mismatch");
          setText("verify-merkle-root", btcPaths[0].merkleRootHex);
          setText(
            "verify-ots-detail",
            "Bitcoin attestation height " +
              btcPaths[0].height +
              " did not match expected block header Merkle root."
          );
          renderMerkleExplorer(trace, cryptoLib);
        } else {
          setPill("verify-ots-status", null, "Pending Bitcoin block");
          setText(
            "verify-ots-detail",
            "Found " + pendingPaths.length + " calendar receipt(s), awaiting Bitcoin block attestation."
          );
          renderMerkleExplorer(trace, cryptoLib);
        }
      } catch (err) {
        setPill("verify-ots-status", false, "✕ OTS verify error");
        setText("verify-ots-detail", String((err && err.message) || err));
      }
    })();

    var pgpPromise = (async function () {
      if (!sigUrl || !pubkeyUrl) return;
      var fprEl = document.getElementById("verify-pgp-fpr");
      try {
        var results = await Promise.all([
          fetch(sigUrl, { cache: "no-store" }),
          fetch(pubkeyUrl, { cache: "no-store" })
        ]);
        if (!results[0].ok) throw new Error("Signature HTTP " + results[0].status);
        if (!results[1].ok) throw new Error("Public key HTTP " + results[1].status);
        var sigText = await results[0].text();
        var pubText = await results[1].text();
        var res = await cryptoLib.verifyDetachedPgp(recBuf, sigText, pubText);
        if (!res.ok) {
          setPill("verify-pgp-status", false, "✕ Signature invalid");
          setText("verify-pgp-detail", res.error || "OpenPGP Ed25519 verification failed.");
          if (fprEl) fprEl.hidden = true;
          return;
        }
        if (expectedFpr && res.fingerprint !== expectedFpr) {
          setPill("verify-pgp-status", false, "✕ Unexpected signing key");
          setText(
            "verify-pgp-detail",
            "Signature is valid for " +
              res.fingerprintFormatted +
              ", but this record expects " +
              cryptoLib.formatFingerprint(expectedFpr) +
              "."
          );
          if (fprEl) {
            fprEl.textContent = res.fingerprintFormatted;
            fprEl.hidden = false;
          }
          return;
        }
        var shortFpr = res.fingerprint.slice(0, 4) + "…" + res.fingerprint.slice(-4);
        setPill("verify-pgp-status", true, "✓ Ed25519 Signature Verified (" + shortFpr + ")");
        setText(
          "verify-pgp-detail",
          "Verified RFC 4880 EdDSA (" +
            res.hashAlgo +
            ") detached signature · Signed " +
            (res.createdIso || "unknown time") +
            " · Key ID " +
            res.keyId +
            (res.userId ? " · " + res.userId : "") +
            "."
        );
        if (fprEl) {
          fprEl.textContent = res.fingerprintFormatted;
          fprEl.hidden = false;
        }
      } catch (err) {
        setPill("verify-pgp-status", false, "✕ PGP verify error");
        setText("verify-pgp-detail", String((err && err.message) || err));
        if (fprEl) fprEl.hidden = true;
      }
    })();

    await Promise.all([otsPromise, pgpPromise]);
  }

  function init() {
    var btn = document.getElementById("btn-verify-record");
    if (btn) btn.addEventListener("click", runVerification);
    runVerification();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
