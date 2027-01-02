/* Client-side Mastercoin Record & OpenTimestamps v1 verifier.
 * Strict CSP safe: zero inline styles, zero innerHTML, zero external requests.
 * Fetches only the local canonical JSON record, optional prev record, and detached .ots proof on 'self'.
 */
(function () {
  "use strict";

  var HEADER_MAGIC = [
    0x00, 0x4f, 0x70, 0x65, 0x6e, 0x54, 0x69, 0x6d, 0x65, 0x73, 0x74, 0x61,
    0x6d, 0x70, 0x73, 0x00, 0x00, 0x50, 0x72, 0x6f, 0x6f, 0x66, 0x00, 0xbf,
    0x89, 0xe2, 0xe8, 0x84, 0xe8, 0x92, 0x94
  ];
  var TAG_PENDING = "83dfe30d2ef90c8e";
  var TAG_BITCOIN = "0588960d73d71901";
  var TAG_LITECOIN = "06860d73d71901d7";
  var OP_SHA256 = 0x08;
  var OP_APPEND = 0xf0;
  var OP_PREPEND = 0xf1;

  function toHex(bytes) {
    var out = "";
    for (var i = 0; i < bytes.length; i++) {
      var h = bytes[i].toString(16);
      out += h.length === 1 ? "0" + h : h;
    }
    return out;
  }

  function reverseHex(hex) {
    var out = "";
    for (var i = hex.length - 2; i >= 0; i -= 2) {
      out += hex.slice(i, i + 2);
    }
    return out;
  }

  function concatBytes(a, b) {
    var res = new Uint8Array(a.length + b.length);
    res.set(a, 0);
    res.set(b, a.length);
    return res;
  }

  function Reader(bytes) {
    this.bytes = bytes;
    this.pos = 0;
  }
  Reader.prototype.byte = function () {
    if (this.pos >= this.bytes.length) throw new Error("unexpected end of OTS proof");
    return this.bytes[this.pos++];
  };
  Reader.prototype.read = function (n) {
    if (this.pos + n > this.bytes.length) throw new Error("unexpected end of OTS proof");
    var slice = this.bytes.subarray(this.pos, this.pos + n);
    this.pos += n;
    return slice;
  };
  Reader.prototype.varuint = function () {
    var value = 0;
    var shift = 0;
    while (true) {
      var b = this.byte();
      value += (b & 0x7f) * Math.pow(2, shift);
      if (!(b & 0x80)) return value;
      shift += 7;
      if (shift > 53) throw new Error("varuint overflow");
    }
  };
  Reader.prototype.varbytes = function (maxLen) {
    var len = this.varuint();
    if (maxLen && len > maxLen) throw new Error("varbytes exceeds limit");
    return this.read(len);
  };

  async function sha256Bytes(bytes) {
    var buf = await window.crypto.subtle.digest("SHA-256", bytes);
    return new Uint8Array(buf);
  }

  function decodeUtf8(bytes) {
    if (window.TextDecoder) return new TextDecoder().decode(bytes);
    var s = "";
    for (var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return s;
  }

  function parseAttestation(r) {
    var tagHex = toHex(r.read(8));
    var payload = r.varbytes(100000);
    var pr = new Reader(payload);
    if (tagHex === TAG_PENDING) {
      return { kind: "pending", uri: decodeUtf8(pr.varbytes(1024)) };
    }
    if (tagHex === TAG_BITCOIN) {
      return { kind: "bitcoin", height: pr.varuint() };
    }
    if (tagHex === TAG_LITECOIN) {
      return { kind: "litecoin", height: pr.varuint() };
    }
    return { kind: "unknown", tagHex: tagHex };
  }

  async function verifyOtsTree(r, msg, stats, out) {
    async function step(tag) {
      if (tag === 0x00) {
        var att = parseAttestation(r);
        out.push({ att: att, msgHex: toHex(msg) });
        return;
      }
      var nextMsg;
      if (tag === OP_SHA256) {
        stats.ops++;
        nextMsg = await sha256Bytes(msg);
      } else if (tag === OP_APPEND) {
        stats.ops++;
        var suffix = r.varbytes(65536);
        nextMsg = concatBytes(msg, suffix);
      } else if (tag === OP_PREPEND) {
        stats.ops++;
        var prefix = r.varbytes(65536);
        nextMsg = concatBytes(prefix, msg);
      } else {
        throw new Error("unsupported OTS op 0x" + tag.toString(16));
      }
      await verifyOtsTree(r, nextMsg, stats, out);
    }

    var tag = r.byte();
    while (tag === 0xff) {
      await step(r.byte());
      tag = r.byte();
    }
    await step(tag);
  }

  async function parseAndWalkOts(proofBytes) {
    var r = new Reader(proofBytes);
    var magic = r.read(HEADER_MAGIC.length);
    for (var i = 0; i < HEADER_MAGIC.length; i++) {
      if (magic[i] !== HEADER_MAGIC[i]) throw new Error("invalid OpenTimestamps header");
    }
    var ver = r.varuint();
    if (ver !== 1) throw new Error("unsupported OTS version " + ver);
    var hashOp = r.byte();
    if (hashOp !== OP_SHA256) throw new Error("unsupported OTS file hash op 0x" + hashOp.toString(16));
    var fileDigest = r.read(32);
    var stats = { ops: 0 };
    var attestations = [];
    await verifyOtsTree(r, fileDigest, stats, attestations);
    return {
      fileDigestHex: toHex(fileDigest),
      ops: stats.ops,
      attestations: attestations
    };
  }

  function setPill(id, ok, text) {
    var node = document.getElementById(id);
    if (!node) return;
    node.textContent = text;
    node.className = "verify-pill " + (ok === true ? "verify-pill-ok" : ok === false ? "verify-pill-err" : "verify-pill-pending");
  }

  function setText(id, text) {
    var node = document.getElementById(id);
    if (node) node.textContent = text;
  }

  async function runVerification() {
    var panel = document.getElementById("verify-panel");
    if (!panel) return;
    var recordUrl = (panel.getAttribute("data-record") || "").trim();
    var prevRecordUrl = (panel.getAttribute("data-prev-record") || "").trim();
    var otsUrl = (panel.getAttribute("data-ots") || "").trim();
    var expectedSha = (panel.getAttribute("data-expected-sha") || "").toLowerCase();
    var expectedHeight = Number(panel.getAttribute("data-expected-height") || "0");
    var expectedMerkle = (panel.getAttribute("data-expected-merkle") || "").toLowerCase();

    if (!window.crypto || !window.crypto.subtle) {
      setPill("verify-sha-status", false, "Web Crypto unavailable");
      if (prevRecordUrl) setPill("verify-prev-status", false, "Web Crypto unavailable");
      setPill("verify-ots-status", otsUrl ? false : null, otsUrl ? "Web Crypto unavailable" : "Pending OTS stamp");
      return;
    }

    setPill("verify-sha-status", null, "Hashing locally…");
    if (prevRecordUrl) setPill("verify-prev-status", null, "Verifying chain link…");
    if (otsUrl) {
      setPill("verify-ots-status", null, "Walking OTS tree…");
    } else {
      setPill("verify-ots-status", null, "Pending OTS stamp");
    }

    var recBuf;
    var computedSha;
    var parsedRecord = null;
    try {
      var recResp = await fetch(recordUrl, { cache: "no-store" });
      if (!recResp.ok) throw new Error("HTTP " + recResp.status);
      recBuf = new Uint8Array(await recResp.arrayBuffer());
      computedSha = toHex(await sha256Bytes(recBuf));
      setText("verify-sha-val", computedSha);
      if (computedSha === expectedSha) {
        setPill("verify-sha-status", true, "✓ Verified match");
      } else {
        setPill("verify-sha-status", false, "✕ SHA-256 mismatch");
      }
      var recText = decodeUtf8(recBuf);
      try {
        parsedRecord = JSON.parse(recText);
      } catch (e) {
        parsedRecord = null;
      }
      var rawPre = document.getElementById("raw-json-pre");
      if (rawPre) {
        rawPre.textContent = parsedRecord ? JSON.stringify(parsedRecord, null, 2) : recText;
      }
    } catch (err) {
      setPill("verify-sha-status", false, "✕ Load error");
      setText("verify-sha-val", String(err.message || err));
      if (prevRecordUrl) setPill("verify-prev-status", false, "Skipped");
      if (otsUrl) setPill("verify-ots-status", false, "Skipped");
      return;
    }

    if (prevRecordUrl) {
      try {
        var claimedPrev = parsedRecord && typeof parsedRecord.prev === "string"
          ? parsedRecord.prev.trim().toLowerCase()
          : "";
        if (!/^[0-9a-f]{64}$/.test(claimedPrev)) {
          setPill("verify-prev-status", false, "✕ Prev hash mismatch");
          setText("verify-prev-val", claimedPrev || "null");
          setText("verify-prev-detail", "Current record does not carry a valid 64-hex SHA-256 prev hash.");
        } else {
          var prevResp = await fetch(prevRecordUrl, { cache: "no-store" });
          if (!prevResp.ok) throw new Error("HTTP " + prevResp.status);
          var prevBuf = new Uint8Array(await prevResp.arrayBuffer());
          var prevSha = toHex(await sha256Bytes(prevBuf));
          setText("verify-prev-val", prevSha);
          if (prevSha === claimedPrev) {
            setPill("verify-prev-status", true, "✓ Chain link verified");
            setText(
              "verify-prev-detail",
              "Fetched previous record (" + prevBuf.length.toLocaleString("en-US") +
              " bytes) and computed SHA-256 locally. Exact match with this record's prev field."
            );
          } else {
            setPill("verify-prev-status", false, "✕ Prev hash mismatch");
            setText(
              "verify-prev-detail",
              "Computed SHA-256 of previous record (" + prevSha + ") does not match this record's prev (" + claimedPrev + ")."
            );
          }
        }
      } catch (err) {
        setPill("verify-prev-status", false, "✕ Chain load error");
        setText("verify-prev-detail", String(err.message || err));
      }
    }

    if (!otsUrl) {
      setPill("verify-ots-status", null, "Pending OTS stamp");
      return;
    }

    try {
      var otsResp = await fetch(otsUrl, { cache: "no-store" });
      if (!otsResp.ok) throw new Error("HTTP " + otsResp.status);
      var otsBuf = new Uint8Array(await otsResp.arrayBuffer());
      var walk = await parseAndWalkOts(otsBuf);
      if (walk.fileDigestHex !== computedSha) {
        setPill("verify-ots-status", false, "✕ Proof digest mismatch");
        setText("verify-ots-detail", "OTS file digest " + walk.fileDigestHex + " does not equal record SHA-256.");
        return;
      }
      var btcAtts = walk.attestations.filter(function (x) { return x.att.kind === "bitcoin"; });
      var pendingAtts = walk.attestations.filter(function (x) { return x.att.kind === "pending"; });
      var matched = btcAtts.filter(function (x) {
        return (!expectedHeight || x.att.height === expectedHeight) &&
          (!expectedMerkle || reverseHex(x.msgHex) === expectedMerkle);
      });
      if (matched.length > 0) {
        var h = matched[0].att.height;
        var merkleDisplay = reverseHex(matched[0].msgHex);
        setPill("verify-ots-status", true, "✓ Confirmed in BTC #" + h.toLocaleString("en-US"));
        setText("verify-merkle-root", merkleDisplay);
        setText(
          "verify-ots-detail",
          "Replayed " + walk.ops + " OpenTimestamps Merkle operations (" + otsBuf.length.toLocaleString("en-US") + " bytes) across " +
          matched.length + " Bitcoin-attested path" + (matched.length === 1 ? "" : "s") +
          (pendingAtts.length ? " (" + pendingAtts.length + " calendar receipt" + (pendingAtts.length === 1 ? "" : "s") + ")" : "") +
          ". Byte-reversed root matches block header #" + h.toLocaleString("en-US") + "."
        );
      } else if (btcAtts.length > 0) {
        setPill("verify-ots-status", false, "✕ Header root mismatch");
        setText("verify-merkle-root", reverseHex(btcAtts[0].msgHex));
        setText("verify-ots-detail", "Bitcoin attestation height " + btcAtts[0].att.height + " did not match expected block header Merkle root.");
      } else {
        setPill("verify-ots-status", null, "Pending Bitcoin block");
        setText("verify-ots-detail", "Found " + pendingAtts.length + " calendar receipt(s), awaiting Bitcoin block attestation.");
      }
    } catch (err) {
      setPill("verify-ots-status", false, "✕ OTS verify error");
      setText("verify-ots-detail", String(err.message || err));
    }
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
