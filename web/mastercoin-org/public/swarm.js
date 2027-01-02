/* Mastercoin Swarm Heartbeat & 2-Minute QA Mission Control
 * Strict CSP safe: zero inline style mutations, zero HTML injection sinks,
 * zero external dependencies. Works offline via bundled snapshot.
 */
(function (root) {
  "use strict";

  var REPO = "mastercoin-MSC/mastercoin-core";
  var GITHUB_OPEN_URL = "https://api.github.com/repos/" + REPO + "/pulls?state=open&per_page=100";
  var GITHUB_CLOSED_URL = "https://api.github.com/repos/" + REPO + "/pulls?state=closed&sort=updated&direction=desc&per_page=30";
  var SIGNET_SUMMARY_URL = "https://signet-api.mastercoin.org/summary";

  var ATTACK_CARD_PROMPT =
    "\"Pick one open card in doc/mastercoin/ATTACK-CARDS.md and use up the rest of my plan before it resets tonight — smallest repro or coverage report, stop and report when budget ends.\"";

  var ATOM_FEEDS = [
    {
      id: "updates",
      title: "Mastercoin Updates",
      url: "https://mastercoin.org/updates/feed.xml"
    },
    {
      id: "commits",
      title: "Main Branch Commits",
      url: "https://github.com/mastercoin-MSC/mastercoin-core/commits/main.atom"
    },
    {
      id: "releases",
      title: "Releases & Signed Tags",
      url: "https://github.com/mastercoin-MSC/mastercoin-core/releases.atom"
    }
  ];

  var FALLBACK_SNAPSHOT = {
    capturedAt: "2027-01-02T18:05:00Z",
    mergedPrs: [
      { number: 1238, merged_at: "2027-01-02T18:04:41Z", title: "ci: run Commerce & Wallet Node.js test suites in GitHub Actions" },
      { number: 1243, merged_at: "2027-01-02T18:04:37Z", title: "fix(desktop): harden swap bridge against DNS leaks, SSRF, and unsafe maker" },
      { number: 1264, merged_at: "2027-01-02T18:02:10Z", title: "web: add interactive sapphire mesh and proof-flow stage to hero" },
      { number: 1255, merged_at: "2027-01-02T17:57:06Z", title: "docs(mastercoin): credit hypothesis-next on Attack Card #1 and refresh Round 1" },
      { number: 1217, merged_at: "2027-01-02T17:46:30Z", title: "feat(pos): emit zero-PII DCAN v1 ownership & warranty transfer bundles" },
      { number: 1215, merged_at: "2027-01-02T17:46:27Z", title: "feat(classifieds): live Sorter Leaderboard, 1-click toggles, local WoT" },
      { number: 1212, merged_at: "2027-01-02T17:46:23Z", title: "feat(sdk): federated SorterRegistry, honesty scorecard & local WoT re-ranker" },
      { number: 1256, merged_at: "2027-01-02T17:08:24Z", title: "web: remove Open Collective reference from home page" }
    ],
    readyPrs: [
      { number: 1263, branch: "feat/desktop-mclisting-and-wallet-cutoffs", labels: ["needs-qa", "2-min-qa"], title: "feat(desktop): native .mclisting verifier & fail-closed wallet transaction cut-offs" },
      { number: 1260, branch: "feat/listing-studio-private-media-gallery", labels: ["needs-qa", "2-min-qa"], title: "feat(commerce): Listing Studio, private padded media/video, fail-closed runtime gate & hash-verified gallery" },
      { number: 1247, branch: "feat/community-verify-pr-and-qa-rule", labels: ["needs-qa", "2-min-qa"], title: "feat(contrib): add one-command verify_pr.py and 1-AI + 1-Human QA rule" },
      { number: 1239, branch: "feat/commerce-regtest-dcan-e2e", labels: ["needs-qa", "2-min-qa"], title: "feat(commerce-e2e): add cross-language Commerce -> DCAN v1 settlement harness" },
      { number: 1198, branch: "feat/contrib-wallet-commerce-bridge", labels: ["needs-qa", "2-min-qa"], title: "feat(contrib): universal zero-dep Wallet-Commerce Bridge & 4-wallet interop suite (#806, #70)" },
      { number: 1197, branch: "feat/pwa-wallet-commerce-pay-and-receipts", labels: ["needs-qa", "2-min-qa"], title: "feat(wallet): Commerce Pay & Offline Receipt Verifier panel for wallet.mastercoin.org (#806, #70)" },
      { number: 1196, branch: "feat/extension-commerce-draft-subs-receipts", labels: ["needs-qa", "2-min-qa"], title: "feat(extension): mastercoin-draft:// checkout, subscription mandates & RFC 9162 receipt verification (#806, #70)" },
      { number: 1262, branch: "feat/qt-commerce-mclisting-verifier", labels: ["needs-qa"], title: "feat(qt): native .mclisting bundle verifier & MC-XXXXXXXX checkout parity in mastercoin-qt CommerceDialog" },
      { number: 1074, branch: "feat/escrow-federated-commerce-discovery", labels: ["needs-qa"], title: "feat(escrow): federated trillion-item commerce discovery & untrusted scatter-gather verification (#70, #806)" },
      { number: 967, branch: "feat/escrow-freebay-privacy-dial", labels: ["needs-qa"], title: "feat(escrow): Freebay 3-axis privacy dial, FBP1 circle-sealed listings & MSCM1 zero-leakage mirror relay (#70)" },
      { number: 965, branch: "feat/wallets-mscm1-pq-stealth-comm-and-privacy-dial", labels: ["needs-qa"], title: "feat(wallets): MSCM1 wallet-key-native hybrid-PQ stealth messaging & Freebay privacy dial (#70, #806)" },
      { number: 959, branch: "feat/escrow-freebay-mirror-cli-and-dcan", labels: ["needs-qa"], title: "feat(escrow): Freebay Tor P2P mirror, mastercoin-freebay CLI & L1 DCAN provenance (#70)" },
      { number: 954, branch: "feat/wallets-trust-adaptive-commerce-hub", labels: ["needs-qa"], title: "feat(wallets): Trust-Adaptive 1-Tap Checkout, Order Hub, E2EE chat, POS QR & Undo Window (#806, #70)" },
      { number: 1274, branch: "feat/batcher-l1-nullifier-reconcile", labels: [], title: "feat(batcher): wire STARK-verified Bitcoin L1 MCPT nullifier ingestion & conflict halt (#381, #1171)" },
      { number: 1273, branch: "fix/dex-expired-accept-propertyid-and-desired-btc-bounds", labels: [], title: "fix(omnicore): fix eraseExpiredAccepts propertyId parsing and guard calculateDesiredBTC" },
      { number: 1272, branch: "feat/private-view-p3a4-batch-verifier", labels: [], title: "feat(private-view): zero-trust P3A4 folded batch & statement Merkle verifier" },
      { number: 1257, branch: "ci/gate-cpp-workflows-by-path", labels: [], title: "ci: gate Qt, OmniJ, and Linux push workflows on source paths" }
    ]
  };

  var L1_CI_RE = /(?:^|[^a-z])(omnicore|mastercoin-qt|qt|depends|workflows?)(?:$|[^a-z])|(?:^|[\s/(\-])(src|\.github|ci)\/|(?:^|[\s/])ci\s*[:(]/i;
  var CRYPTO_RE = /(?:^|[^a-z])(shielded|stark|swaps?|perps|pqsb|ledger-core|consensus-ffi|badges?|batcher|private-view|escrow|mscm1|freebay|dcan|wallets?|extension|desktop)(?:$|[^a-z])/i;

  function normalizePrNumber(value) {
    var n = Math.trunc(Number(value));
    return Number.isFinite(n) && n > 0 ? n : 0;
  }

  function cleanSingleLine(value, maxLen) {
    var s = String(value === undefined || value === null ? "" : value)
      .replace(/[\r\n\t]+/g, " ")
      .replace(/\s{2,}/g, " ")
      .trim();
    if (maxLen && s.length > maxLen) {
      return s.slice(0, maxLen - 1) + "…";
    }
    return s;
  }

  function getLabels(pr) {
    if (!pr || !Array.isArray(pr.labels)) return [];
    var out = [];
    for (var i = 0; i < pr.labels.length; i++) {
      var lbl = pr.labels[i];
      var name = typeof lbl === "string" ? lbl : (lbl && lbl.name ? String(lbl.name) : "");
      name = cleanSingleLine(name, 48);
      if (name) out.push(name);
    }
    return out;
  }

  function getBranch(pr) {
    if (!pr) return "";
    if (typeof pr.branch === "string") return cleanSingleLine(pr.branch, 120);
    if (pr.head && typeof pr.head.ref === "string") return cleanSingleLine(pr.head.ref, 120);
    return "";
  }

  function prUrl(number) {
    var n = normalizePrNumber(number);
    return "https://github.com/" + REPO + "/pull/" + n;
  }

  function classifyPr(pr) {
    var title = cleanSingleLine(pr && pr.title, 240);
    var branch = getBranch(pr);
    var labels = getLabels(pr);
    var lowerLabels = labels.map(function (l) { return l.toLowerCase(); });
    var text = title + " " + branch;
    var hasQuick = lowerLabels.indexOf("2-min-qa") !== -1;
    var hasNeedsQa = lowerLabels.indexOf("needs-qa") !== -1;

    if (L1_CI_RE.test(text)) {
      return {
        category: "l1-ci",
        tierLabel: "2-of-2 / Maintainer L1",
        badgeLabel: "Maintainer L1",
        badgeClass: "badge-l1",
        requiredVerdicts: 2,
        isQuick: hasQuick,
        needsQa: hasNeedsQa,
        labels: labels
      };
    }

    if (CRYPTO_RE.test(text)) {
      return {
        category: "crypto",
        tierLabel: "2-of-2 Distinct-Lineage QA",
        badgeLabel: "2-of-2 QA",
        badgeClass: "badge-crypto",
        requiredVerdicts: 2,
        isQuick: hasQuick,
        needsQa: hasNeedsQa,
        labels: labels
      };
    }

    return {
      category: "web-docs",
      tierLabel: "1-of-1 QA",
      badgeLabel: "1-of-1 QA",
      badgeClass: "badge-web",
      requiredVerdicts: 1,
      isQuick: hasQuick,
      needsQa: hasNeedsQa,
      labels: labels
    };
  }

  function selectSuiteCommand(pr) {
    var cls = classifyPr(pr);
    var title = cleanSingleLine(pr && pr.title, 240);
    var branch = getBranch(pr);
    var lower = (title + " " + branch).toLowerCase();

    if (cls.category === "l1-ci") {
      if (/(?:^|[\s/])ci\s*[:/(]|\bworkflows?\b|\.github\//.test(lower) && lower.indexOf("omnicore") === -1) {
        return "python3 contrib/mastercoin/tools/audit_codebase_cohesion.py && python3 contrib/mastercoin/tools/feature_gate_inventory.py";
      }
      return "git diff --stat origin/main...HEAD && make -C src -j\"$(nproc)\" test/test_omnicore && src/test/test_omnicore --report_level=short";
    }

    if (cls.category === "crypto") {
      if (lower.indexOf("private-view") !== -1) {
        return "cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-private-view";
      }
      if (lower.indexOf("batcher") !== -1) {
        return "cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-batcher";
      }
      if (lower.indexOf("shielded") !== -1) {
        return "python3 contrib/mastercoin/tools/check_shielded_mirror.py && cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded";
      }
      if (lower.indexOf("stark") !== -1) {
        return "cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-stark";
      }
      if (lower.indexOf("desktop") !== -1) {
        return "cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-desktop";
      }
      if (lower.indexOf("regtest") !== -1) {
        return "python3 contrib/mastercoin/tools/regtest_rust_e2e.py";
      }
      if (lower.indexOf("escrow") !== -1 || lower.indexOf("freebay") !== -1 || lower.indexOf("mscm1") !== -1) {
        return "cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-escrow";
      }
      if (lower.indexOf("extension") !== -1) {
        return "node --test web/mastercoin-extension/test/*.mjs";
      }
      if (lower.indexOf("wallet") !== -1) {
        return "node --test web/mastercoin-wallet/test/*.mjs";
      }
      var crateMatches = ["swap", "perps", "pqsb", "ledger-core", "consensus-ffi", "badge"];
      for (var i = 0; i < crateMatches.length; i++) {
        if (lower.indexOf(crateMatches[i]) !== -1) {
          return "cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-" + crateMatches[i];
        }
      }
      return "cargo test --release --manifest-path rust/Cargo.toml";
    }

    if (lower.indexOf("contrib") !== -1 || lower.indexOf("verify_pr") !== -1) {
      return "git diff --stat origin/main...HEAD && python3 contrib/mastercoin/tools/audit_codebase_cohesion.py";
    }
    if (lower.indexOf("web") !== -1) {
      return "node --test web/mastercoin-org/test/*.mjs";
    }
    if (lower.indexOf("doc") !== -1) {
      return "python3 contrib/mastercoin/tools/check_doc_links.py && python3 contrib/mastercoin/tools/feature_gate_inventory.py";
    }
    return "cargo test --release --manifest-path rust/Cargo.toml && node --test web/mastercoin-org/test/*.mjs";
  }

  function buildCliCheck(pr) {
    var num = normalizePrNumber(pr && pr.number);
    var suite = selectSuiteCommand(pr);
    return (
      "git fetch origin pull/" + num + "/head:refs/heads/qa-" + num +
      " && git worktree add /tmp/mc-qa-" + num + " qa-" + num +
      " && cd /tmp/mc-qa-" + num +
      " && " + suite +
      " && cd - && git worktree remove /tmp/mc-qa-" + num +
      " && git branch -D qa-" + num
    );
  }

  function buildAgentPrompt(pr) {
    var num = normalizePrNumber(pr && pr.number);
    var title = cleanSingleLine(pr && pr.title, 220);
    var branch = getBranch(pr) || "pull/" + num + "/head";
    var cls = classifyPr(pr);
    var suite = selectSuiteCommand(pr);
    var url = prUrl(num);

    return [
      "You are performing independent adversarial QA on " + REPO + " PR #" + num + " (" + url + ").",
      "Title: " + title,
      "Branch: " + branch,
      "Review tier: " + cls.tierLabel + (cls.isQuick ? " (2-min-qa quick win)" : ""),
      "",
      "Steps:",
      "1. Fetch the exact PR head into an isolated worktree (never edit main or the primary checkout):",
      "   git fetch origin pull/" + num + "/head:refs/heads/qa-" + num + " && git worktree add /tmp/mc-qa-" + num + " qa-" + num,
      "2. Run the matching verification suite inside /tmp/mc-qa-" + num + ":",
      "   " + suite,
      "3. Perform an adversarial diff review against origin/main...HEAD checking:",
      "   - Untrusted-input bounds, integer overflow, SSRF/DNS leaks, and fail-closed error handling",
      "   - Negative tests covering failure modes and malformed inputs",
      "   - Consensus parity (v0.12.0.1 untouched on main; new L1 gates stay behind NEVER_ACTIVATED_BLOCK)",
      "   - Strict CSP hygiene for web/ changes (zero inline scripts/styles/handlers, zero DOM HTML injection sinks, zero JS inline-style mutations)",
      "4. Remove the temporary worktree and branch when finished:",
      "   git worktree remove /tmp/mc-qa-" + num + " && git branch -D qa-" + num,
      "5. Print a concise, ready-to-paste GitHub comment for PR #" + num + " starting with your verdict (PASS or BLOCK), exact head SHA, your model lineage (e.g. Claude / Codex / Gemini / human), exact test command + pass/fail counts, and any concrete findings with file:line references. Never fabricate unrun checks."
    ].join("\n");
  }

  function sortPrs(prs) {
    return prs.slice().sort(function (a, b) {
      var ca = classifyPr(a);
      var cb = classifyPr(b);
      if (ca.isQuick !== cb.isQuick) return ca.isQuick ? -1 : 1;
      if (ca.needsQa !== cb.needsQa) return ca.needsQa ? -1 : 1;
      return normalizePrNumber(b.number) - normalizePrNumber(a.number);
    });
  }

  function formatRelativeTime(iso, nowMs) {
    var ts = Date.parse(iso || "");
    if (!Number.isFinite(ts)) return "recent";
    var now = Number.isFinite(nowMs) ? nowMs : Date.now();
    var diffSec = Math.round((now - ts) / 1000);
    if (diffSec < 60) return "just now";
    if (diffSec < 3600) return Math.floor(diffSec / 60) + "m ago";
    if (diffSec < 86400) return Math.floor(diffSec / 3600) + "h ago";
    return Math.floor(diffSec / 86400) + "d ago";
  }

  function formatNumber(n) {
    return typeof n === "number" && Number.isFinite(n) ? n.toLocaleString("en-US") : "—";
  }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = text;
    return node;
  }

  var api = {
    REPO: REPO,
    ATTACK_CARD_PROMPT: ATTACK_CARD_PROMPT,
    ATOM_FEEDS: ATOM_FEEDS,
    FALLBACK_SNAPSHOT: FALLBACK_SNAPSHOT,
    classifyPr: classifyPr,
    selectSuiteCommand: selectSuiteCommand,
    buildCliCheck: buildCliCheck,
    buildAgentPrompt: buildAgentPrompt,
    sortPrs: sortPrs,
    formatRelativeTime: formatRelativeTime,
    prUrl: prUrl
  };

  root.MastercoinSwarm = api;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }

  /* Browser UI Initialization */
  if (typeof document === "undefined" || !document.getElementById) return;

  function initDom() {
    var queueList = document.getElementById("swarm-queue-list");
    if (!queueList) return;

    var shippedList = document.getElementById("swarm-shipped-list");
    var shippedFoot = document.getElementById("swarm-shipped-foot");
    var feedList = document.getElementById("swarm-feed-list");
    var filterBar = document.getElementById("swarm-filters");
    var searchInput = document.getElementById("swarm-search");
    var resultCount = document.getElementById("swarm-result-count");
    var refreshBtn = document.getElementById("btn-refresh-live");
    var sourcePill = document.getElementById("swarm-source-pill");
    var sourceDot = document.getElementById("swarm-source-dot");
    var sourceLabel = document.getElementById("swarm-source-label");
    var updatedEl = document.getElementById("swarm-updated");
    var noteEl = document.getElementById("swarm-note");
    var kpiMerged = document.getElementById("kpi-merged");
    var kpiMergedSub = document.getElementById("kpi-merged-sub");
    var kpiReady = document.getElementById("kpi-ready");
    var kpiReadySub = document.getElementById("kpi-ready-sub");
    var kpiQuick = document.getElementById("kpi-quick");
    var kpiQuickSub = document.getElementById("kpi-quick-sub");
    var kpiSignet = document.getElementById("kpi-signet");
    var kpiSignetSub = document.getElementById("kpi-signet-sub");
    var toastEl = document.getElementById("swarm-toast");
    var attackHeroBtn = document.getElementById("btn-copy-attack-prompt");
    var attackSyncBtn = document.getElementById("btn-copy-attack-sync");

    var state = {
      mergedPrs: FALLBACK_SNAPSHOT.mergedPrs.slice(),
      readyPrs: sortPrs(FALLBACK_SNAPSHOT.readyPrs),
      mergedSource: "snapshot",
      readySource: "snapshot",
      signetTip: null,
      signetSub: "Querying signet-api.mastercoin.org…",
      filter: "all",
      query: "",
      mergedCount24h: FALLBACK_SNAPSHOT.mergedPrs.length,
      lastUpdatedAt: FALLBACK_SNAPSHOT.capturedAt
    };

    var toastTimer = null;

    function showToast(msg) {
      if (!toastEl) return;
      toastEl.textContent = msg;
      toastEl.hidden = false;
      clearTimeout(toastTimer);
      toastTimer = setTimeout(function () {
        toastEl.hidden = true;
      }, 2200);
    }

    function fallbackCopy(text, onDone) {
      var ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.className = "sr-copy-buf";
      document.body.appendChild(ta);
      ta.select();
      try {
        document.execCommand("copy");
        onDone();
      } catch (e) {}
      document.body.removeChild(ta);
    }

    function copyText(text, btn, toastMsg) {
      function flash() {
        if (btn) {
          var prev = btn.dataset.origLabel || btn.textContent;
          btn.dataset.origLabel = prev;
          btn.textContent = "Copied ✓";
          btn.classList.add("is-copied");
          clearTimeout(btn._copyTimer);
          btn._copyTimer = setTimeout(function () {
            btn.textContent = prev;
            btn.classList.remove("is-copied");
          }, 1700);
        }
        showToast(toastMsg || "Copied to clipboard.");
      }

      if (typeof navigator !== "undefined" && navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(flash, function () {
          fallbackCopy(text, flash);
        });
      } else {
        fallbackCopy(text, flash);
      }
    }

    function renderFeeds() {
      if (!feedList) return;
      feedList.textContent = "";
      for (var i = 0; i < ATOM_FEEDS.length; i++) {
        (function (feed) {
          var row = el("div", "feed-row");
          var main = el("div", "feed-row-main");
          main.appendChild(el("strong", "", feed.title));
          main.appendChild(el("code", "", feed.url));

          var actions = el("div", "feed-row-actions");
          var copyBtn = el("button", "btn btn-ghost feed-copy-btn", "Copy feed");
          copyBtn.type = "button";
          copyBtn.addEventListener("click", function () {
            copyText(feed.url, copyBtn, "Copied " + feed.title + " Atom URL.");
          });

          var openLink = el("a", "btn btn-secondary feed-copy-btn", "Open ↗");
          openLink.href = feed.url;
          openLink.target = "_blank";
          openLink.rel = "noopener noreferrer";

          actions.appendChild(copyBtn);
          actions.appendChild(openLink);
          row.appendChild(main);
          row.appendChild(actions);
          feedList.appendChild(row);
        })(ATOM_FEEDS[i]);
      }
    }

    function renderKpis() {
      var counts = computeCounts(state.readyPrs);
      if (kpiMerged) kpiMerged.textContent = formatNumber(state.mergedCount24h);
      if (kpiMergedSub) {
        var latest = state.mergedPrs[0];
        if (state.mergedSource === "live") {
          kpiMergedSub.textContent = latest ? "Latest: #" + normalizePrNumber(latest.number) + " (" + formatRelativeTime(latest.merged_at) + ")" : "Last 24 hours on main";
        } else {
          kpiMergedSub.textContent = latest ? "Snapshot · latest #" + normalizePrNumber(latest.number) : "Bundled 24h snapshot";
        }
      }
      if (kpiReady) kpiReady.textContent = formatNumber(counts.all);
      if (kpiReadySub) {
        kpiReadySub.textContent = state.readySource === "live" ? "Live open non-draft PRs" : "Bundled prioritized queue";
      }
      if (kpiQuick) kpiQuick.textContent = formatNumber(counts["2-min-qa"]);
      if (kpiQuickSub) {
        kpiQuickSub.textContent = counts["2-min-qa"] === 1 ? "1 fast worktree check" : counts["2-min-qa"] + " fast worktree checks";
      }
      if (kpiSignet) {
        kpiSignet.textContent = typeof state.signetTip === "number" ? formatNumber(state.signetTip) : "—";
      }
      if (kpiSignetSub) {
        kpiSignetSub.textContent = state.signetSub;
      }

      if (filterBar) {
        var countNodes = filterBar.querySelectorAll("[data-count-for]");
        for (var i = 0; i < countNodes.length; i++) {
          var key = countNodes[i].getAttribute("data-count-for");
          if (Object.prototype.hasOwnProperty.call(counts, key)) {
            countNodes[i].textContent = String(counts[key]);
          }
        }
      }
    }

    function renderSourceBar(noteMessage) {
      var githubLive = state.readySource === "live" && state.mergedSource === "live";
      var partialLive = state.readySource === "live" || state.mergedSource === "live";
      if (sourcePill && sourceDot && sourceLabel) {
        sourcePill.classList.remove("is-live", "is-cached");
        sourceDot.classList.remove("hb-dot-warn");
        if (githubLive) {
          sourcePill.classList.add("is-live");
          sourceLabel.textContent = "Live GitHub API";
        } else if (partialLive) {
          sourcePill.classList.add("is-cached");
          sourceDot.classList.add("hb-dot-warn");
          sourceLabel.textContent = "Partial live feed";
        } else {
          sourcePill.classList.add("is-cached");
          sourceDot.classList.add("hb-dot-warn");
          sourceLabel.textContent = "Cached snapshot";
        }
      }
      if (updatedEl) {
        var d = new Date(state.lastUpdatedAt);
        if (Number.isFinite(d.getTime())) {
          updatedEl.textContent = githubLive
            ? "Synced " + d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" })
            : "Snapshot: " + d.toISOString().replace(".000Z", "Z");
        } else {
          updatedEl.textContent = "Snapshot active";
        }
      }
      if (noteEl && noteMessage) {
        noteEl.textContent = noteMessage;
      }
    }

    function renderShipped() {
      if (!shippedList) return;
      shippedList.textContent = "";
      var items = state.mergedPrs.slice(0, 6);
      var nowMs = Date.now();

      for (var i = 0; i < items.length; i++) {
        var pr = items[i];
        var num = normalizePrNumber(pr.number);
        var card = el("article", "shipped-card");

        var meta = el("div", "shipped-meta");
        var left = el("div", "shipped-meta-left");
        left.appendChild(el("span", "swarm-badge badge-merged", "✓ Merged"));
        left.appendChild(el("span", "shipped-pr", "#" + num));

        var timeEl = el("time", "shipped-time", formatRelativeTime(pr.merged_at, nowMs));
        if (pr.merged_at) {
          timeEl.setAttribute("datetime", String(pr.merged_at));
          timeEl.setAttribute("title", String(pr.merged_at));
        }

        meta.appendChild(left);
        meta.appendChild(timeEl);

        var title = el("h3", "shipped-title", cleanSingleLine(pr.title, 180));
        var link = el("a", "shipped-link", "View PR #" + num + " ↗");
        link.href = prUrl(num);
        link.target = "_blank";
        link.rel = "noopener noreferrer";

        card.appendChild(meta);
        card.appendChild(title);
        card.appendChild(link);
        shippedList.appendChild(card);
      }

      if (shippedFoot) {
        shippedFoot.textContent = "Showing latest " + items.length + " of " + state.mergedPrs.length +
          (state.mergedSource === "live" ? " recent merges fetched live from GitHub." : " recent merges from the bundled snapshot.");
      }
    }

    function computeCounts(prs) {
      var counts = {
        all: prs.length,
        "2-min-qa": 0,
        "needs-qa": 0,
        crypto: 0,
        "web-docs": 0,
        "l1-ci": 0
      };
      for (var i = 0; i < prs.length; i++) {
        var cls = classifyPr(prs[i]);
        if (cls.isQuick) counts["2-min-qa"] += 1;
        if (cls.needsQa) counts["needs-qa"] += 1;
        if (Object.prototype.hasOwnProperty.call(counts, cls.category)) {
          counts[cls.category] += 1;
        }
      }
      return counts;
    }

    function matchesFilter(pr, cls, filter) {
      if (filter === "all") return true;
      if (filter === "2-min-qa") return cls.isQuick;
      if (filter === "needs-qa") return cls.needsQa;
      return cls.category === filter;
    }

    function matchesQuery(pr, cls, rawQuery) {
      var q = (rawQuery || "").trim().toLowerCase();
      if (!q) return true;
      var hay = (
        "#" + normalizePrNumber(pr.number) + " " +
        normalizePrNumber(pr.number) + " " +
        cleanSingleLine(pr.title, 260) + " " +
        getBranch(pr) + " " +
        cls.labels.join(" ") + " " +
        cls.tierLabel + " " +
        cls.badgeLabel
      ).toLowerCase();
      var terms = q.split(/\s+/).filter(Boolean);
      for (var i = 0; i < terms.length; i++) {
        if (hay.indexOf(terms[i]) === -1) return false;
      }
      return true;
    }

    function renderQueue() {
      queueList.textContent = "";
      var filtered = [];
      for (var i = 0; i < state.readyPrs.length; i++) {
        var pr = state.readyPrs[i];
        var cls = classifyPr(pr);
        if (matchesFilter(pr, cls, state.filter) && matchesQuery(pr, cls, state.query)) {
          filtered.push({ pr: pr, cls: cls });
        }
      }

      if (resultCount) {
        resultCount.textContent = "Showing " + filtered.length + " of " + state.readyPrs.length + " ready PRs";
      }

      if (filtered.length === 0) {
        var empty = el("div", "swarm-empty");
        empty.appendChild(el("h3", "", "No matching pull requests"));
        empty.appendChild(el("p", "", "Try clearing the search box or switching back to All Ready."));
        var resetBtn = el("button", "btn btn-secondary", "Reset filters");
        resetBtn.type = "button";
        resetBtn.addEventListener("click", function () {
          state.filter = "all";
          state.query = "";
          if (searchInput) searchInput.value = "";
          syncFilterButtons();
          renderQueue();
        });
        empty.appendChild(resetBtn);
        queueList.appendChild(empty);
        return;
      }

      for (var j = 0; j < filtered.length; j++) {
        (function (entry) {
          var pr = entry.pr;
          var cls = entry.cls;
          var num = normalizePrNumber(pr.number);
          var branch = getBranch(pr);
          var suite = selectSuiteCommand(pr);
          var cliCmd = buildCliCheck(pr);
          var promptText = buildAgentPrompt(pr);

          var card = el("article", "pr-card cat-" + cls.category + (cls.isQuick ? " is-quick" : ""));

          var top = el("div", "pr-card-top");
          var badges = el("div", "pr-badges");
          badges.appendChild(el("span", "pr-num", "#" + num));
          if (cls.isQuick) {
            badges.appendChild(el("span", "swarm-badge badge-quick", "⚡ 2-min QA"));
          }
          badges.appendChild(el("span", "swarm-badge " + cls.badgeClass, cls.badgeLabel));
          if (cls.needsQa) {
            badges.appendChild(el("span", "swarm-badge badge-needs", "Needs QA"));
          }
          top.appendChild(badges);
          if (branch) {
            top.appendChild(el("code", "pr-branch", branch));
          }

          var titleHeading = el("h3", "pr-title");
          var titleLink = el("a", "", cleanSingleLine(pr.title, 240));
          titleLink.href = prUrl(num);
          titleLink.target = "_blank";
          titleLink.rel = "noopener noreferrer";
          titleHeading.appendChild(titleLink);

          var metaLine = el("div", "pr-meta-line");
          metaLine.appendChild(el("span", "pr-tier-note", cls.tierLabel));
          metaLine.appendChild(el("code", "pr-suite-preview", suite));

          var actions = el("div", "pr-actions");
          var promptBtn = el("button", "btn btn-primary pr-action-btn", "🤖 Copy AI Agent Prompt");
          promptBtn.type = "button";
          promptBtn.addEventListener("click", function () {
            copyText(promptText, promptBtn, "Copied AI agent QA prompt for PR #" + num + ".");
          });

          var cliBtn = el("button", "btn btn-secondary pr-action-btn", "⚡ Copy 2-Min CLI Check");
          cliBtn.type = "button";
          cliBtn.addEventListener("click", function () {
            copyText(cliCmd, cliBtn, "Copied isolated worktree check for PR #" + num + ".");
          });

          var openBtn = el("a", "btn btn-ghost pr-action-btn", "Open PR #" + num + " ↗");
          openBtn.href = prUrl(num);
          openBtn.target = "_blank";
          openBtn.rel = "noopener noreferrer";

          actions.appendChild(promptBtn);
          actions.appendChild(cliBtn);
          actions.appendChild(openBtn);

          var details = el("details", "pr-cli-details");
          details.appendChild(el("summary", "", "Preview isolated worktree command"));
          details.appendChild(el("pre", "pr-cli-code", cliCmd));

          card.appendChild(top);
          card.appendChild(titleHeading);
          card.appendChild(metaLine);
          card.appendChild(actions);
          card.appendChild(details);
          queueList.appendChild(card);
        })(filtered[j]);
      }
    }

    function syncFilterButtons() {
      if (!filterBar) return;
      var btns = filterBar.querySelectorAll(".swarm-filter-pill");
      for (var i = 0; i < btns.length; i++) {
        var active = btns[i].getAttribute("data-filter") === state.filter;
        btns[i].classList.toggle("is-active", active);
        btns[i].setAttribute("aria-pressed", active ? "true" : "false");
      }
    }

    function fetchJson(url) {
      return fetch(url, {
        cache: "no-store",
        headers: { Accept: "application/vnd.github+json" }
      }).then(function (resp) {
        if (!resp.ok) {
          var err = new Error("HTTP " + resp.status);
          err.status = resp.status;
          throw err;
        }
        return resp.json();
      });
    }

    function fetchSignet() {
      return fetch(SIGNET_SUMMARY_URL, { cache: "no-store" })
        .then(function (resp) {
          if (!resp.ok) throw new Error("HTTP " + resp.status);
          return resp.json();
        })
        .then(function (data) {
          if (data && typeof data.tip_height === "number" && Number.isFinite(data.tip_height)) {
            state.signetTip = data.tip_height;
            var h = typeof data.tip_hash === "string" ? data.tip_hash : "";
            state.signetSub = h ? h.slice(0, 10) + "…" + h.slice(-8) : "Public Signet live";
          } else {
            state.signetSub = "Live summary unavailable";
          }
        })
        .catch(function () {
          state.signetTip = null;
          state.signetSub = "Offline · visit signet.mastercoin.org";
        });
    }

    function refreshLive() {
      if (refreshBtn) {
        refreshBtn.disabled = true;
        refreshBtn.textContent = "Refreshing…";
      }

      var rateLimited = false;

      var openReq = fetchJson(GITHUB_OPEN_URL)
        .then(function (data) {
          if (!Array.isArray(data)) throw new Error("Invalid open PR list");
          var ready = [];
          for (var i = 0; i < data.length; i++) {
            var item = data[i];
            if (!item || item.draft === true) continue;
            var num = normalizePrNumber(item.number);
            if (!num) continue;
            ready.push({
              number: num,
              branch: item.head && item.head.ref ? String(item.head.ref) : "",
              labels: getLabels(item),
              title: cleanSingleLine(item.title, 240)
            });
          }
          state.readyPrs = sortPrs(ready);
          state.readySource = "live";
        })
        .catch(function (err) {
          if (err && (err.status === 403 || err.status === 429)) rateLimited = true;
          state.readySource = "snapshot";
        });

      var closedReq = fetchJson(GITHUB_CLOSED_URL)
        .then(function (data) {
          if (!Array.isArray(data)) throw new Error("Invalid closed PR list");
          var merged = [];
          var now = Date.now();
          var within24h = 0;
          for (var i = 0; i < data.length; i++) {
            var item = data[i];
            if (!item || !item.merged_at) continue;
            var num = normalizePrNumber(item.number);
            if (!num) continue;
            var ts = Date.parse(item.merged_at);
            if (Number.isFinite(ts) && now - ts <= 86400000) {
              within24h += 1;
            }
            merged.push({
              number: num,
              merged_at: String(item.merged_at),
              title: cleanSingleLine(item.title, 220)
            });
          }
          merged.sort(function (a, b) {
            return (Date.parse(b.merged_at) || 0) - (Date.parse(a.merged_at) || 0);
          });
          if (merged.length > 0) {
            state.mergedPrs = merged;
            state.mergedCount24h = within24h;
            state.mergedSource = "live";
          }
        })
        .catch(function (err) {
          if (err && (err.status === 403 || err.status === 429)) rateLimited = true;
          state.mergedSource = "snapshot";
        });

      var signetReq = fetchSignet();

      Promise.allSettled([openReq, closedReq, signetReq]).then(function () {
        if (state.readySource === "live" || state.mergedSource === "live") {
          state.lastUpdatedAt = new Date().toISOString();
        } else {
          state.lastUpdatedAt = FALLBACK_SNAPSHOT.capturedAt;
        }

        var noteMsg = "Live GitHub PR queue and Signet block tip loaded directly in your browser (zero backend proxy, zero tracking).";
        if (state.readySource !== "live" || state.mergedSource !== "live") {
          noteMsg = rateLimited
            ? "Unauthenticated GitHub API rate limit reached — showing bundled snapshot captured " + FALLBACK_SNAPSHOT.capturedAt + ". Refresh in a few minutes or open PRs directly on GitHub."
            : "Could not reach api.github.com right now — showing bundled snapshot captured " + FALLBACK_SNAPSHOT.capturedAt + ". Everything remains copy-ready offline.";
        }

        renderSourceBar(noteMsg);
        renderKpis();
        renderShipped();
        renderQueue();

        if (refreshBtn) {
          refreshBtn.disabled = false;
          refreshBtn.textContent = "Refresh live";
        }
      });
    }

    if (filterBar) {
      filterBar.addEventListener("click", function (ev) {
        var btn = ev.target.closest ? ev.target.closest(".swarm-filter-pill") : null;
        if (!btn) return;
        var next = btn.getAttribute("data-filter");
        if (!next) return;
        state.filter = next;
        syncFilterButtons();
        renderQueue();
      });
    }

    if (searchInput) {
      searchInput.addEventListener("input", function () {
        state.query = searchInput.value || "";
        renderQueue();
      });
    }

    if (refreshBtn) {
      refreshBtn.addEventListener("click", refreshLive);
    }

    if (attackHeroBtn) {
      attackHeroBtn.addEventListener("click", function () {
        copyText(ATTACK_CARD_PROMPT, attackHeroBtn, "Copied Idle-AI Attack Card prompt.");
      });
    }

    if (attackSyncBtn) {
      attackSyncBtn.addEventListener("click", function () {
        copyText(ATTACK_CARD_PROMPT, attackSyncBtn, "Copied Idle-AI Attack Card prompt.");
      });
    }

    initPulseCanvas();
    renderFeeds();
    renderSourceBar("Showing bundled snapshot while checking live GitHub API and Signet summary endpoints.");
    renderKpis();
    renderShipped();
    renderQueue();
    refreshLive();
  }

  function isDarkTheme() {
    var attr = document.documentElement.getAttribute("data-theme");
    if (attr === "dark") return true;
    if (attr === "light") return false;
    return typeof window.matchMedia === "function" && window.matchMedia("(prefers-color-scheme: dark)").matches;
  }

  function initPulseCanvas() {
    var canvas = document.getElementById("swarm-pulse-canvas");
    if (!canvas || !canvas.getContext) return;
    var ctx = canvas.getContext("2d");
    if (!ctx) return;

    var reduceMotion = typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    var width = 0;
    var height = 0;
    var nodes = [];
    var rafId = 0;
    var startTs = Date.now();

    function seedNodes() {
      nodes = [];
      for (var i = 0; i < 18; i++) {
        nodes.push({
          angle: (Math.PI * 2 * i) / 18 + (i % 3) * 0.14,
          radius: 0.16 + ((i * 37) % 100) / 210,
          speed: (i % 2 === 0 ? 1 : -1) * (0.00018 + (i % 5) * 0.00004),
          size: 1.8 + (i % 3) * 1.1,
          emerald: i % 4 === 0
        });
      }
    }

    function resize() {
      var rect = canvas.getBoundingClientRect();
      var dpr = Math.min(window.devicePixelRatio || 1, 2);
      width = Math.max(1, Math.floor(rect.width));
      height = Math.max(1, Math.floor(rect.height));
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    }

    function drawFrame(nowMs) {
      ctx.clearRect(0, 0, width, height);
      var dark = isDarkTheme();
      var cx = width > 720 ? width * 0.8 : width * 0.88;
      var cy = height * 0.5;
      var maxR = Math.max(width, height) * 0.52;
      var elapsed = nowMs - startTs;

      // Subtle concentric radar rings
      for (var r = 1; r <= 4; r++) {
        var ringR = (maxR * r) / 4;
        ctx.beginPath();
        ctx.arc(cx, cy, ringR, 0, Math.PI * 2);
        ctx.strokeStyle = dark ? "rgba(56, 189, 248, 0.09)" : "rgba(0, 91, 153, 0.08)";
        ctx.lineWidth = 1;
        ctx.stroke();
      }

      // Expanding heartbeat wave
      var pulse = (elapsed % 4200) / 4200;
      var pulseR = 18 + pulse * maxR;
      var pulseAlpha = (1 - pulse) * (dark ? 0.28 : 0.22);
      ctx.beginPath();
      ctx.arc(cx, cy, pulseR, 0, Math.PI * 2);
      ctx.strokeStyle = dark
        ? "rgba(52, 211, 153, " + pulseAlpha.toFixed(3) + ")"
        : "rgba(18, 112, 81, " + pulseAlpha.toFixed(3) + ")";
      ctx.lineWidth = 1.6;
      ctx.stroke();

      // Orbiting swarm nodes + center beacon
      var pts = [];
      for (var i = 0; i < nodes.length; i++) {
        var n = nodes[i];
        var a = n.angle + elapsed * n.speed;
        var px = cx + Math.cos(a) * maxR * n.radius;
        var py = cy + Math.sin(a) * maxR * n.radius;
        pts.push({ x: px, y: py, emerald: n.emerald, size: n.size });
      }

      for (var j = 0; j < pts.length; j++) {
        var p = pts[j];
        var q = pts[(j + 3) % pts.length];
        ctx.beginPath();
        ctx.moveTo(p.x, p.y);
        ctx.lineTo(q.x, q.y);
        ctx.strokeStyle = dark ? "rgba(56, 189, 248, 0.06)" : "rgba(0, 91, 153, 0.05)";
        ctx.lineWidth = 1;
        ctx.stroke();

        ctx.beginPath();
        ctx.arc(p.x, p.y, p.size, 0, Math.PI * 2);
        if (p.emerald) {
          ctx.fillStyle = dark ? "rgba(52, 211, 153, 0.65)" : "rgba(18, 112, 81, 0.45)";
        } else {
          ctx.fillStyle = dark ? "rgba(56, 189, 248, 0.55)" : "rgba(0, 91, 153, 0.36)";
        }
        ctx.fill();
      }

      ctx.beginPath();
      ctx.arc(cx, cy, 4.5, 0, Math.PI * 2);
      ctx.fillStyle = dark ? "rgba(52, 211, 153, 0.85)" : "rgba(18, 112, 81, 0.72)";
      ctx.fill();

      if (!reduceMotion) {
        rafId = window.requestAnimationFrame(function () {
          drawFrame(Date.now());
        });
      }
    }

    seedNodes();
    resize();
    drawFrame(Date.now());

    window.addEventListener("resize", function () {
      resize();
      if (reduceMotion) drawFrame(Date.now());
    }, { passive: true });

    var obs = typeof MutationObserver === "function"
      ? new MutationObserver(function () {
        if (reduceMotion) drawFrame(Date.now());
      })
      : null;
    if (obs) {
      obs.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
    }

    document.addEventListener("visibilitychange", function () {
      if (document.hidden && rafId) {
        window.cancelAnimationFrame(rafId);
        rafId = 0;
      } else if (!document.hidden && !reduceMotion && !rafId) {
        drawFrame(Date.now());
      }
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initDom);
  } else {
    initDom();
  }
})(typeof globalThis !== "undefined" ? globalThis : this);
