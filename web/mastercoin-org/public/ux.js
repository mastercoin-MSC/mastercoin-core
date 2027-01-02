/* Site-wide UX enhancements for mastercoin.org:
 * - Zero-dependency Cmd+K / Ctrl+K command palette with smart txid/address jump to Signet Verifier
 * - One-click Copy buttons on <pre> snippets and SHA-256 digests
 * Strict CSP safe: zero inline styles, zero innerHTML, zero external dependencies.
 */
(function () {
  "use strict";

  var ITEMS = [
    { group: "Live Apps & Actions", title: "Live Heartbeat & QA Swarm", sub: "2-min PR QA queue, AI review prompts & feeds", href: "/swarm.html", keys: "swarm qa review pr queue heartbeat 2-min-qa needs-qa atom" },
    { group: "Live Apps & Actions", title: "Protocol Wire & msc1 Lab", sub: "Interactive Bech32m mutator, Class C codec & router", href: "/lab.html", keys: "lab wire msc1 smsc1 bech32m op_return class c codec exodus" },
    { group: "Live Apps & Actions", title: "Vault Safety Attack Simulator", sub: "Try to rob a Reversible / Rate-Limited vault (Phase 3)", href: "/vault-sim.html", keys: "vault sim simulator reversible rate limit clawback sweep type 10 11 12 14" },
    { group: "Live Apps & Actions", title: "Open Web Wallet", sub: "Self-custodial PQ browser PWA (Signet)", href: "https://wallet.mastercoin.org/", keys: "wallet pwa smsc1 send receive balance" },
    { group: "Live Apps & Actions", title: "Get Signet Test Coins", sub: "Free public Signet faucet for testing", href: "https://faucet.mastercoin.org/", keys: "faucet coins signet btc tb1" },
    { group: "Live Apps & Actions", title: "Signet Verifier", sub: "Inspect MCPT shielded proofs & PQSB spends", href: "https://signet.mastercoin.org/", keys: "verifier explorer proof stark qsb mcpt" },
    { group: "Live Apps & Actions", title: "Record Vault Demo", sub: "Client-side encrypted Bitcoin L1 anchoring", href: "https://records-demo.mastercoin.org/", keys: "records demo anchor vault ots" },
    { group: "Live Apps & Actions", title: "Download Mastercoin Core v24.1.0rc1", sub: "Signed binaries, SHA-256 sums & local verifier", href: "/download.html", keys: "download binary dmg exe linux mac windows sha256 release" },
    { group: "Live Apps & Actions", title: "Security & PGP Verification", sub: "Official GPG keys, offline verify & disclosure", href: "/security.html", keys: "security pgp gpg key fingerprint disclosure audit" },
    { group: "Live Apps & Actions", title: "Live Signet Status", sub: "Node sync health, shielded supply & API endpoints", href: "/status.html", keys: "status health tip block sync api uptime" },
    { group: "Live Apps & Actions", title: "Toggle Light / Dark Theme", sub: "Switch Mastercoin Sapphire color scheme", action: "toggle-theme", keys: "theme dark light auto mode appearance" },

    { group: "Updates & Community", title: "Updates Archive", sub: "Signed engineering dispatches & Atom feed", href: "/updates/", keys: "updates blog news posts dispatches atom feed" },
    { group: "Updates & Community", title: "Issue #002: Phases 0–2 Complete", sub: "Signed v24.1.0rc1, award & multisig proposal", href: "/updates/002-phases-0-2-complete.html", keys: "002 phases release award multisig omnicore 1348" },
    { group: "Updates & Community", title: "Issue #001: Mastercoin enters 2027", sub: "Revival recap, shipped stack & roadmap", href: "/updates/001-entering-2027.html", keys: "001 entering 2027 video revival" },
    { group: "Updates & Community", title: "Docs & Specifications Hub", sub: "All 27 rendered protocol specs & guides", href: "/docs/", keys: "docs documentation specs guides reference" },
    { group: "Updates & Community", title: "Hall of Contributors", sub: "People behind Mastercoin, Omni & Core", href: "/contributors.html", keys: "contributors hall people david bernardo alexis" },
    { group: "Updates & Community", title: "Award 2027-001 — Alexis (Mastercoin Record)", sub: "1 MSC award, GPG-signed & anchored in BTC #982,651", href: "/contributors/awards/2027-001-alexis/", keys: "alexis award 2027-001 record hypothesis-next ots 982651 proof" },
    { group: "Updates & Community", title: "Contribute", sub: "Four ways to test, build, review & sponsor", href: "/contribute.html", keys: "contribute pr issue attack cards sponsor" },
    { group: "Updates & Community", title: "Integrate in 5 Minutes", sub: "Exchange checkpoints, RPCs & Rust indexer", href: "/integrate.html", keys: "integrate exchange rpc indexer api checkpoint" },
    { group: "Updates & Community", title: "Agent Directory (llms.txt)", sub: "Machine-readable ground truth & doc index", href: "/llms.txt", keys: "llms txt ai agent directory index" },

    { group: "Protocol Specs (Docs)", title: "Mastercoin Protocol Specification", sub: "Class C encoding, Omni v0.12.0.1 & wire rules", href: "/docs/mastercoin-spec.html", keys: "spec protocol class c consensus omni" },
    { group: "Protocol Specs (Docs)", title: "Address Formats", sub: "Legacy, Taproot, QSB & Mastercoin encodings", href: "/docs/address-formats.html", keys: "address formats base58 bech32m p2tr p2wpkh" },
    { group: "Protocol Specs (Docs)", title: "Unified msc1 Address Spec", sub: "Single envelope for public, shielded & PQ rails", href: "/docs/unified-msc1.html", keys: "msc1 smsc1 tmsc1 unified zip316 tlv bech32m" },
    { group: "Protocol Specs (Docs)", title: "Fee Model & Dust Physics", sub: "Miner fees, dust lockup & STO fee reduction", href: "/docs/fees.html", keys: "fees dust sat vb sto reduction" },
    { group: "Protocol Specs (Docs)", title: "Feature Gate Inventory", sub: "Every rules.{h,cpp} activation gate disposition", href: "/docs/feature-gates.html", keys: "feature gates activation never_activated_block rules" },
    { group: "Protocol Specs (Docs)", title: "Whitepaper Audit", sub: "Original Second Bitcoin Whitepaper vs live code", href: "/docs/whitepaper-audit.html", keys: "whitepaper audit willett 10 primitives" },
    { group: "Protocol Specs (Docs)", title: "Privacy Foundation", sub: "Threat model, viewing keys & shielded design", href: "/docs/privacy-foundation.html", keys: "privacy viewing key shielded threat model" },
    { group: "Protocol Specs (Docs)", title: "Plonky3 STARK Private Transfers", sub: "Hash-only zero-setup shielded pool (MCPT)", href: "/docs/stark-private-transfer.html", keys: "stark plonky3 mcpt private transfer zero knowledge zk" },
    { group: "Protocol Specs (Docs)", title: "Quantum-Safe Bitcoin (QSB) Adoption", sub: "Post-quantum spending on unmodified L1", href: "/docs/qsb-adoption.html", keys: "qsb quantum post quantum hash based config a" },
    { group: "Protocol Specs (Docs)", title: "PQSB-SegWit Design", sub: "SegWit witness format for PQ authorization", href: "/docs/pqsb-segwit.html", keys: "pqsb segwit p2sh p2wsh witness script" },
    { group: "Protocol Specs (Docs)", title: "Hash-Only Crypto Resilience", sub: "Removing elliptic-curve assumptions tier by tier", href: "/docs/hash-only-crypto.html", keys: "hash only post quantum slh-dsa curve resilience" },
    { group: "Protocol Specs (Docs)", title: "Revival Roadmap", sub: "Phases 0–3 parity, Rust layers, pegs & privacy", href: "/docs/revival-roadmap.html", keys: "roadmap phases revival plan" },
    { group: "Protocol Specs (Docs)", title: "Commerce Primitives", sub: "Escrow, receipts, gasless sponsor & POS", href: "/docs/commerce-primitives.html", keys: "commerce escrow receipts sponsor merchant pos" },
    { group: "Protocol Specs (Docs)", title: "Pegged Currencies Design", sub: "mBTC vaults & 120%-bonded mUSD stablecoins", href: "/docs/peg-design.html", keys: "peg musd mbtc stablecoin vault por mcpr1" },
    { group: "Protocol Specs (Docs)", title: "L1 Anchor Specification", sub: "OP_RETURN anchor envelope for records", href: "/docs/l1-anchor-spec.html", keys: "anchor op_return records merkle" },
    { group: "Protocol Specs (Docs)", title: "BitVM Bridge Profile", sub: "Wrapped-BTC BitVM design & trust assumptions", href: "/docs/bitvm-bridge.html", keys: "bitvm bridge wrapped btc watcher peg" },
    { group: "Protocol Specs (Docs)", title: "Clearinghouse & Private Linking", sub: "Cross-chain RFQ clearinghouse & E2EE private link", href: "/docs/clearinghouse-private-link.html", keys: "clearinghouse rfq private link atomic swap xmr" },
    { group: "Protocol Specs (Docs)", title: "Transfer Cost Model", sub: "Byte sizes, fees & batching economics", href: "/docs/cost-model.html", keys: "cost model bytes vbytes fees batching" },
    { group: "Protocol Specs (Docs)", title: "Issuer Quickstart", sub: "Issue & verify tokens with Rust tooling", href: "/docs/issuer-quickstart.html", keys: "issuer quickstart token create regtest" },
    { group: "Protocol Specs (Docs)", title: "Desktop, Privacy & QSB Guide", sub: "Mastercoin-Qt, -light mode & quantum vaults", href: "/docs/desktop-quantum-guide.html", keys: "desktop qt light mode quantum user guide" },
    { group: "Protocol Specs (Docs)", title: "Explorer Integration Guide", sub: "Decode Class C, MCPT & QSB for explorers", href: "/docs/explorer-integration.html", keys: "explorer integration decode json" },
    { group: "Protocol Specs (Docs)", title: "Operator Configuration Inventory", sub: "Flags, env vars & secret-sensitivity guide", href: "/docs/operator-config.html", keys: "operator config flags env secrets node" },
    { group: "Protocol Specs (Docs)", title: "Try Post-Quantum Signet", sub: "Hands-on guide for QSB & shielded transfers", href: "/docs/signet-pq-try-it.html", keys: "signet pq try guide walkthrough" },
    { group: "Protocol Specs (Docs)", title: "Verify Milestones", sub: "Reproduce mainnet QSB proof & test suites", href: "/docs/verify-milestones.html", keys: "verify milestones 981797 proof reproduce" },
    { group: "Protocol Specs (Docs)", title: "Reproducible Builds (Guix)", sub: "Build with Guix & check multi-target SHA-256 sums", href: "/docs/reproducible-build.html", keys: "reproducible guix build sha256 attestations" },
    { group: "Protocol Specs (Docs)", title: "Security Review Checklist", sub: "Adversarial review guide for PRs", href: "/docs/security-review-checklist.html", keys: "security review checklist audit qa" },
    { group: "Protocol Specs (Docs)", title: "Your First PR", sub: "Build, test & submit a DCO-signed PR", href: "/docs/first-pr.html", keys: "first pr dco contribute onboarding" }
  ];

  var TXID_RE = /^[0-9a-fA-F]{64}$/;
  var ADDR_RE = /^(?:smsc1|tmsc1|rmsc1|msc1|tb1|bc1|[13mn2])[a-zA-Z0-9]{20,}$/;

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = text;
    return node;
  }

  function makeSearchSvg() {
    var ns = "http://www.w3.org/2000/svg";
    var svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("width", "15");
    svg.setAttribute("height", "15");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "2");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    svg.setAttribute("aria-hidden", "true");
    var c = document.createElementNS(ns, "circle");
    c.setAttribute("cx", "11");
    c.setAttribute("cy", "11");
    c.setAttribute("r", "7");
    var p = document.createElementNS(ns, "path");
    p.setAttribute("d", "m20 20-3.5-3.5");
    svg.appendChild(c);
    svg.appendChild(p);
    return svg;
  }

  function copyText(text, btn) {
    function flash() {
      var prev = btn.dataset.origLabel || btn.textContent;
      btn.dataset.origLabel = prev;
      btn.textContent = "Copied ✓";
      btn.classList.add("is-copied");
      clearTimeout(btn._copyTimer);
      btn._copyTimer = setTimeout(function () {
        btn.textContent = prev;
        btn.classList.remove("is-copied");
      }, 1600);
    }

    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(flash, function () {
        fallbackCopy(text, flash);
      });
    } else {
      fallbackCopy(text, flash);
    }
  }

  function fallbackCopy(text, done) {
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.className = "sr-copy-buf";
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand("copy");
      done();
    } catch (e) {}
    document.body.removeChild(ta);
  }

  function toggleTheme() {
    var btn = document.getElementById("btn-theme");
    if (btn) {
      btn.click();
      return;
    }
    var root = document.documentElement;
    var cur = root.getAttribute("data-theme") || "auto";
    var isDark = cur === "dark" || (cur === "auto" && window.matchMedia("(prefers-color-scheme: dark)").matches);
    var next = isDark ? "light" : "dark";
    var choiceBtn = document.querySelector('[data-theme-choice="' + next + '"]');
    if (choiceBtn) {
      choiceBtn.click();
      return;
    }
    root.setAttribute("data-theme", next);
    try {
      localStorage.setItem("mastercoin-org-theme", next);
      localStorage.setItem("mc-theme", next);
    } catch (e) {}
  }

  function initCopyButtons() {
    var pres = document.querySelectorAll("pre");
    for (var i = 0; i < pres.length; i++) {
      var pre = pres[i];
      if (pre.querySelector("#qs-code")) continue;
      if (pre.parentElement && pre.parentElement.classList.contains("code-wrap")) continue;
      var wrap = el("div", "code-wrap");
      pre.parentNode.insertBefore(wrap, pre);
      wrap.appendChild(pre);
      var btn = el("button", "code-copy-btn", "Copy");
      btn.type = "button";
      btn.setAttribute("aria-label", "Copy snippet");
      (function (targetPre, targetBtn) {
        targetBtn.addEventListener("click", function () {
          copyText((targetPre.textContent || "").trim(), targetBtn);
        });
      })(pre, btn);
      wrap.appendChild(btn);
    }

    var hashes = document.querySelectorAll(".dl-hash");
    for (var j = 0; j < hashes.length; j++) {
      var h = hashes[j];
      if (h.dataset.copyBound === "1") continue;
      h.dataset.copyBound = "1";
      h.classList.add("dl-hash-copy");
      h.setAttribute("role", "button");
      h.setAttribute("tabindex", "0");
      h.setAttribute("title", "Click to copy SHA-256 digest");
      (function (node) {
        function doCopy() {
          var raw = node.dataset.rawHash || (node.textContent || "").trim();
          node.dataset.rawHash = raw;
          copyText(raw, node);
        }
        node.addEventListener("click", doCopy);
        node.addEventListener("keydown", function (ev) {
          if (ev.key === "Enter" || ev.key === " ") {
            ev.preventDefault();
            doCopy();
          }
        });
      })(h);
    }
  }

  function initCmdk() {
    if (document.getElementById("cmdk-backdrop")) return;

    var isMac = /Mac|iPhone|iPad|iPod/i.test(navigator.platform || navigator.userAgent || "");
    var kbdText = isMac ? "⌘K" : "Ctrl K";

    var trigger = document.getElementById("btn-cmdk");
    if (!trigger) {
      trigger = el("button", "nav-search-btn");
      trigger.type = "button";
      trigger.id = "btn-cmdk";
      trigger.setAttribute("aria-label", "Search site (" + kbdText + ")");
      trigger.setAttribute("title", "Search site (" + kbdText + ")");
      trigger.appendChild(makeSearchSvg());
      trigger.appendChild(el("span", "nav-search-label", "Search"));
      trigger.appendChild(el("kbd", "nav-search-kbd", kbdText));

      var navActions = document.querySelector(".nav-actions");
      var themeBtn = document.getElementById("btn-theme");
      if (navActions) {
        navActions.insertBefore(trigger, themeBtn || navActions.firstChild);
      } else {
        var topRow = document.querySelector(".topbar .top");
        var themeGroup = topRow && topRow.querySelector(".theme");
        if (topRow) {
          trigger.classList.add("nav-search-btn-alt");
          topRow.insertBefore(trigger, themeGroup || null);
        }
      }
    }

    var backdrop = el("div", "cmdk-backdrop");
    backdrop.id = "cmdk-backdrop";
    backdrop.hidden = true;
    backdrop.setAttribute("role", "dialog");
    backdrop.setAttribute("aria-modal", "true");
    backdrop.setAttribute("aria-label", "Search Mastercoin");

    var modal = el("div", "cmdk-modal");
    var head = el("div", "cmdk-head");
    head.appendChild(makeSearchSvg());
    var input = el("input", "cmdk-input");
    input.id = "cmdk-input";
    input.type = "search";
    input.autocomplete = "off";
    input.spellcheck = false;
    input.placeholder = "Search specs, updates, apps — or paste a Signet txid / address…";
    input.setAttribute("aria-label", "Search Mastercoin or paste Signet txid or address");
    head.appendChild(input);
    var escBtn = el("button", "cmdk-esc", "Esc");
    escBtn.type = "button";
    escBtn.setAttribute("aria-label", "Close search");
    head.appendChild(escBtn);

    var list = el("div", "cmdk-list");
    list.id = "cmdk-list";
    list.setAttribute("role", "listbox");

    var foot = el("div", "cmdk-foot");
    foot.appendChild(el("span", "", "↑↓ navigate"));
    foot.appendChild(el("span", "", "↵ open"));
    foot.appendChild(el("span", "", "esc close"));
    foot.appendChild(el("span", "cmdk-foot-hint", "Paste 64-hex txid or smsc1/tb1 address"));

    modal.appendChild(head);
    modal.appendChild(list);
    modal.appendChild(foot);
    backdrop.appendChild(modal);
    document.body.appendChild(backdrop);

    var current = [];
    var activeIndex = 0;
    var lastFocus = null;

    function getMatches(raw) {
      var q = (raw || "").trim();
      var lower = q.toLowerCase();
      var results = [];

      if (q && (TXID_RE.test(q) || ADDR_RE.test(q))) {
        results.push({
          group: "Live Signet",
          title: "Inspect on Signet Verifier",
          sub: q,
          href: "https://signet.mastercoin.org/?q=" + encodeURIComponent(q),
          pinned: true
        });
      }

      if (!lower) {
        return results.concat(ITEMS.slice(0, 12));
      }

      var terms = lower.split(/\s+/).filter(Boolean);
      var scored = [];
      for (var i = 0; i < ITEMS.length; i++) {
        var it = ITEMS[i];
        var hay = (it.title + " " + it.sub + " " + it.group + " " + (it.keys || "") + " " + (it.href || "")).toLowerCase();
        var ok = true;
        var score = 0;
        for (var t = 0; t < terms.length; t++) {
          var pos = hay.indexOf(terms[t]);
          if (pos === -1) { ok = false; break; }
          if (it.title.toLowerCase().indexOf(terms[t]) === 0) score += 20;
          else if (it.title.toLowerCase().indexOf(terms[t]) > -1) score += 10;
          else score += 2;
        }
        if (ok) scored.push({ item: it, score: score, idx: i });
      }
      scored.sort(function (a, b) { return b.score - a.score || a.idx - b.idx; });
      for (var j = 0; j < scored.length; j++) {
        results.push(scored[j].item);
      }
      return results;
    }

    function execute(item) {
      if (!item) return;
      close();
      if (item.action === "toggle-theme") {
        toggleTheme();
        return;
      }
      if (item.href) {
        window.location.href = item.href;
      }
    }

    function updateActive() {
      var nodes = list.querySelectorAll(".cmdk-item");
      for (var i = 0; i < nodes.length; i++) {
        var isAct = i === activeIndex;
        nodes[i].classList.toggle("is-active", isAct);
        nodes[i].setAttribute("aria-selected", isAct ? "true" : "false");
        if (isAct && nodes[i].scrollIntoView) {
          nodes[i].scrollIntoView({ block: "nearest" });
        }
      }
    }

    function render() {
      current = getMatches(input.value);
      activeIndex = 0;
      list.textContent = "";

      if (current.length === 0) {
        list.appendChild(el("div", "cmdk-empty", "No matching specs, pages, or actions. Paste a 64-hex txid or smsc1/tb1 address to jump to Signet."));
        return;
      }

      var lastGroup = "";
      for (var i = 0; i < current.length; i++) {
        var item = current[i];
        if (item.group !== lastGroup) {
          lastGroup = item.group;
          list.appendChild(el("div", "cmdk-group", item.group));
        }
        var row = el("button", "cmdk-item" + (item.pinned ? " cmdk-item-pinned" : "") + (i === 0 ? " is-active" : ""));
        row.type = "button";
        row.setAttribute("role", "option");
        row.setAttribute("aria-selected", i === 0 ? "true" : "false");
        var textWrap = el("span", "cmdk-item-main");
        textWrap.appendChild(el("strong", "", item.title));
        textWrap.appendChild(el("span", "cmdk-item-sub", item.sub));
        row.appendChild(textWrap);
        row.appendChild(el("span", "cmdk-item-go", item.action ? "Run" : "↗"));
        (function (idx, it) {
          row.addEventListener("mouseenter", function () {
            activeIndex = idx;
            updateActive();
          });
          row.addEventListener("click", function () {
            execute(it);
          });
        })(i, item);
        list.appendChild(row);
      }
    }

    function open() {
      if (!backdrop.hidden) return;
      lastFocus = document.activeElement;
      backdrop.hidden = false;
      document.body.classList.add("cmdk-open");
      input.value = "";
      render();
      input.focus();
    }

    function close() {
      if (backdrop.hidden) return;
      backdrop.hidden = true;
      document.body.classList.remove("cmdk-open");
      if (lastFocus && lastFocus.focus) lastFocus.focus();
    }

    if (trigger) trigger.addEventListener("click", open);
    escBtn.addEventListener("click", close);
    backdrop.addEventListener("click", function (ev) {
      if (ev.target === backdrop) close();
    });
    input.addEventListener("input", render);
    input.addEventListener("keydown", function (ev) {
      if (ev.key === "ArrowDown") {
        ev.preventDefault();
        if (current.length) {
          activeIndex = (activeIndex + 1) % current.length;
          updateActive();
        }
      } else if (ev.key === "ArrowUp") {
        ev.preventDefault();
        if (current.length) {
          activeIndex = (activeIndex - 1 + current.length) % current.length;
          updateActive();
        }
      } else if (ev.key === "Enter") {
        ev.preventDefault();
        if (current[activeIndex]) execute(current[activeIndex]);
      } else if (ev.key === "Escape") {
        ev.preventDefault();
        close();
      }
    });

    document.addEventListener("keydown", function (ev) {
      if ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === "k") {
        ev.preventDefault();
        if (backdrop.hidden) open(); else close();
        return;
      }
      if (ev.key === "/" && backdrop.hidden && !ev.metaKey && !ev.ctrlKey && !ev.altKey) {
        var t = ev.target;
        var tag = t && t.tagName ? t.tagName.toLowerCase() : "";
        if (tag === "input" || tag === "textarea" || tag === "select" || (t && t.isContentEditable)) return;
        ev.preventDefault();
        open();
      } else if (ev.key === "Escape" && !backdrop.hidden) {
        ev.preventDefault();
        close();
      }
    });
  }

  function init() {
    initCopyButtons();
    initCmdk();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
