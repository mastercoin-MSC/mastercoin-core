/* Client-side SHA-256 verifier for Mastercoin Core v24.1.0rc1 release binaries.
 * Computes digests 100% locally via Web Crypto (crypto.subtle.digest) with zero uploads.
 */
(function () {
  "use strict";

  var KNOWN_HASHES = {
    "10a5ab3779c7bc5279dcbd6e2292bb9f14bfb4ccfb25a1bd19c6a5eac091558a": {
      file: "mastercoin-core-v24.1.0rc1-arm64-apple-darwin.dmg",
      label: "macOS arm64 Disk Image (.dmg)"
    },
    "595f0d60a997bea016fc36328569a3553fb1602298629d814b2c14ed1bbeddc9": {
      file: "mastercoin-core-v24.1.0rc1-arm64-apple-darwin.tar.gz",
      label: "macOS arm64 Tarball (.tar.gz)"
    },
    "5269a74c5cbe2e06cfec81344ea8a79a75a6d96fbe7deaaaff4a832ea0e07286": {
      file: "mastercoin-core-v24.1.0rc1-x86_64-linux-gnu.tar.gz",
      label: "Linux x86_64 Tarball (.tar.gz)"
    },
    "69262a6ee9a7725314c7072430dc48dc77a961fe94bc5669c41ac61ae8dd4f4b": {
      file: "mastercoin-core-v24.1.0rc1-win64-setup.exe",
      label: "Windows 64-bit Installer (-setup.exe)"
    },
    "419cf1017d796319aa05d6b96d3dfa755a4c1af34ab6109327ac547f5c279f3a": {
      file: "mastercoin-core-v24.1.0rc1-win64.zip",
      label: "Windows 64-bit Portable Archive (.zip)"
    }
  };

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = text;
    return node;
  }

  function toHex(buf) {
    var bytes = new Uint8Array(buf);
    var out = "";
    for (var i = 0; i < bytes.length; i++) {
      var h = bytes[i].toString(16);
      out += h.length === 1 ? "0" + h : h;
    }
    return out;
  }

  function init() {
    var drop = document.getElementById("sha-dropzone");
    var fileInput = document.getElementById("sha-file");
    var paste = document.getElementById("sha-paste");
    var checkBtn = document.getElementById("sha-check-btn");
    var result = document.getElementById("sha-result");
    if (!drop || !fileInput || !paste || !checkBtn || !result) return;

    function showResult(ok, headline, detail, hashText) {
      result.hidden = false;
      result.textContent = "";
      result.className = "sha-result " + (ok === true ? "sha-result-ok" : ok === false ? "sha-result-bad" : "sha-result-pending");
      result.appendChild(el("strong", "", headline));
      if (detail) result.appendChild(el("span", "sha-result-detail", detail));
      if (hashText) result.appendChild(el("code", "sha-result-hash", hashText));
    }

    function verifyHash(raw, sourceName) {
      var digest = (raw || "").trim().toLowerCase().replace(/^sha256:/, "");
      if (!/^[0-9a-f]{64}$/.test(digest)) {
        showResult(false, "Invalid SHA-256 digest", "Enter exactly 64 hexadecimal characters (0–9, a–f).", digest || undefined);
        return;
      }
      var match = KNOWN_HASHES[digest];
      if (match) {
        var extra = sourceName && sourceName !== match.file
          ? "File \"" + sourceName + "\" matches official " + match.file + "."
          : "Matches official Mastercoin Core v24.1.0rc1 release file: " + match.file;
        showResult(true, "✓ VERIFIED MATCH — " + match.label, extra, digest);
      } else {
        showResult(
          false,
          "✕ NO MATCH FOR v24.1.0rc1 — DO NOT RUN",
          (sourceName ? "File \"" + sourceName + "\" " : "This digest ") + "does not match any official v24.1.0rc1 release binary.",
          digest
        );
      }
    }

    function hashFile(file) {
      if (!file) return;
      if (!window.crypto || !window.crypto.subtle) {
        showResult(false, "Web Crypto unavailable", "Use a modern HTTPS browser or run sha256sum locally.", undefined);
        return;
      }
      showResult(null, "Computing SHA-256 locally…", file.name + " (" + (file.size / 1048576).toFixed(1) + " MB) — never uploaded.");
      file.arrayBuffer().then(function (buf) {
        return window.crypto.subtle.digest("SHA-256", buf);
      }).then(function (digestBuf) {
        var hex = toHex(digestBuf);
        paste.value = hex;
        verifyHash(hex, file.name);
      }).catch(function () {
        showResult(false, "Could not read file", "Try selecting the file again or verify with sha256sum in your terminal.");
      });
    }

    drop.addEventListener("click", function () { fileInput.click(); });
    drop.addEventListener("keydown", function (ev) {
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        fileInput.click();
      }
    });
    fileInput.addEventListener("change", function () {
      if (fileInput.files && fileInput.files[0]) hashFile(fileInput.files[0]);
      fileInput.value = "";
    });

    ["dragenter", "dragover"].forEach(function (evName) {
      drop.addEventListener(evName, function (ev) {
        ev.preventDefault();
        drop.classList.add("is-dragover");
      });
    });
    ["dragleave", "drop"].forEach(function (evName) {
      drop.addEventListener(evName, function (ev) {
        ev.preventDefault();
        drop.classList.remove("is-dragover");
      });
    });
    drop.addEventListener("drop", function (ev) {
      var files = ev.dataTransfer && ev.dataTransfer.files;
      if (files && files[0]) hashFile(files[0]);
    });

    checkBtn.addEventListener("click", function () { verifyHash(paste.value); });
    paste.addEventListener("keydown", function (ev) {
      if (ev.key === "Enter") {
        ev.preventDefault();
        verifyHash(paste.value);
      }
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
