#!/usr/bin/env node
/**
 * Deterministic zero-dependency documentation renderer for mastercoin.org/docs/.
 * Renders curated specifications from doc/mastercoin/ into strict-CSP static HTML.
 *
 * Usage:
 *   node web/mastercoin-org/scripts/build-docs.mjs          # regenerate docs HTML
 *   node web/mastercoin-org/scripts/build-docs.mjs --check  # exit 1 if stale
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SITE_DIR = path.resolve(__dirname, "..");
const REPO_ROOT = path.resolve(SITE_DIR, "..", "..");
const DOCS_SRC_DIR = path.join(REPO_ROOT, "doc", "mastercoin");
const DOCS_OUT_DIR = path.join(SITE_DIR, "public", "docs");
const GITHUB_DOC_BASE = "https://github.com/mastercoin-MSC/mastercoin-core/blob/main/doc/mastercoin/";
const CHECK_ONLY = process.argv.includes("--check");
const ASSET_VER = "20270102c";
const DOCS_ASSET_VER = "20270102d";

export const CATALOG = [
  { file: "MASTERCOIN-SPEC.md", slug: "mastercoin-spec", category: "Protocol & Consensus", title: "Mastercoin Protocol Specification", summary: "Consolidated wire format, Class C encoding, Omni v0.12.0.1 consensus rules, and transaction semantics." },
  { file: "ADDRESS-FORMATS.md", slug: "address-formats", category: "Protocol & Consensus", title: "Address Formats", summary: "Legacy Bitcoin addresses, Taproot, QSB, and Mastercoin-specific address encoding reference." },
  { file: "UNIFIED-MSC1-ADDRESS-SPEC.md", slug: "unified-msc1", category: "Protocol & Consensus", title: "Unified msc1 Address Spec", summary: "Single human-friendly address envelope supporting public, private, and post-quantum rails." },
  { file: "FEES.md", slug: "fees", category: "Protocol & Consensus", title: "Fee Model & Dust Physics", summary: "Bitcoin miner fees, dust lockups, Send-To-Owners fee behavior, and Phase 3 reduction design." },
  { file: "FEATURE-GATES.md", slug: "feature-gates", category: "Protocol & Consensus", title: "Feature Gate Inventory", summary: "Machine-checked disposition of every rules.{h,cpp} activation gate: active, planned, and retired." },
  { file: "WHITEPAPER-AUDIT.md", slug: "whitepaper-audit", category: "Protocol & Consensus", title: "Whitepaper Audit", summary: "Line-by-line comparison of the original Second Bitcoin Whitepaper against live protocol state." },

  { file: "PRIVACY-FOUNDATION.md", slug: "privacy-foundation", category: "Privacy & Post-Quantum", title: "Privacy Foundation", summary: "Threat model, cryptographic choices, viewing keys, and design principles for shielded Mastercoin." },
  { file: "STARK-PRIVATE-TRANSFER-SPEC.md", slug: "stark-private-transfer", category: "Privacy & Post-Quantum", title: "Plonky3 STARK Private Transfers", summary: "Zero-trusted-setup hash-only STARK shielded pool (MCPT) design and Signet verification format." },
  { file: "QSB-ADOPTION.md", slug: "qsb-adoption", category: "Privacy & Post-Quantum", title: "Quantum-Safe Bitcoin (QSB) Adoption", summary: "Hash-based post-quantum spending on unmodified Bitcoin L1 using QSB Config A." },
  { file: "PQSB-SEGWIT-DESIGN.md", slug: "pqsb-segwit", category: "Privacy & Post-Quantum", title: "PQSB-SegWit Design", summary: "SegWit witness design for hash-based post-quantum authorization and Signet testing." },
  { file: "HASH-ONLY-CRYPTO-RESILIENCE.md", slug: "hash-only-crypto", category: "Privacy & Post-Quantum", title: "Hash-Only Crypto Resilience", summary: "Tier-by-tier program removing elliptic-curve assumptions in favor of hash-based cryptography." },

  { file: "REVIVAL-ROADMAP.md", slug: "revival-roadmap", category: "Roadmap, Pegs & Commerce", title: "Revival Roadmap", summary: "Phased plan from Omni v0.12.0.1 consensus parity through Rust layers, pegs, and privacy." },
  { file: "COMMERCE-PRIMITIVES.md", slug: "commerce-primitives", category: "Roadmap, Pegs & Commerce", title: "Commerce Primitives", summary: "Non-custodial escrow, receipts, gasless sponsoring, and merchant settlement building blocks." },
  { file: "PEG-DESIGN.md", slug: "peg-design", category: "Roadmap, Pegs & Commerce", title: "Pegged Currencies Design", summary: "1:1 mBTC vaults and 120%-bonded mUSD stablecoins behind activation gates." },
  { file: "L1-ANCHOR-SPEC.md", slug: "l1-anchor-spec", category: "Roadmap, Pegs & Commerce", title: "L1 Anchor Specification", summary: "Compact Bitcoin OP_RETURN anchor envelope for verifiable off-chain records and checkpoints." },
  { file: "BITVM-BRIDGE.md", slug: "bitvm-bridge", category: "Roadmap, Pegs & Commerce", title: "BitVM Bridge Profile", summary: "Wrapped-BTC BitVM bridge design profile and trust assumptions for the peg design." },
  { file: "CLEARINGHOUSE-AND-PRIVATE-LINK.md", slug: "clearinghouse-private-link", category: "Roadmap, Pegs & Commerce", title: "Clearinghouse & Private Linking", summary: "Zero-custodian cross-chain RFQ clearinghouse and encrypted private-link architecture." },
  { file: "COST-MODEL.md", slug: "cost-model", category: "Roadmap, Pegs & Commerce", title: "Transfer Cost Model", summary: "Concrete byte sizes, fees, and batching economics explaining what Mastercoin transfers cost." },

  { file: "ISSUER-QUICKSTART.md", slug: "issuer-quickstart", category: "Guides & Security", title: "Issuer Quickstart", summary: "Issue, manage, and verify tokens on regtest and Signet using zero-dependency Rust tooling." },
  { file: "DESKTOP-AND-QUANTUM-GUIDE.md", slug: "desktop-quantum-guide", category: "Guides & Security", title: "Desktop, Privacy & QSB Guide", summary: "User guide for Mastercoin-Qt, 0-Download Light Mode, shielded tabs, and quantum-safe vaults." },
  { file: "EXPLORER-INTEGRATION.md", slug: "explorer-integration", category: "Guides & Security", title: "Explorer Integration Guide", summary: "Decode Class C payloads, MCPT proofs, and QSB spends for block explorers and indexers." },
  { file: "OPERATOR-CONFIG.md", slug: "operator-config", category: "Guides & Security", title: "Operator Configuration Inventory", summary: "Configuration flags, environment variables, and secret-sensitivity guide for node operators." },
  { file: "SIGNET-PQ-TRY-IT.md", slug: "signet-pq-try-it", category: "Guides & Security", title: "Try Post-Quantum Signet", summary: "Step-by-step hands-on guide to testing QSB spends and shielded transfers on public Signet." },
  { file: "VERIFY-MILESTONES.md", slug: "verify-milestones", category: "Guides & Security", title: "Verify Milestones", summary: "Independently reproduce mainnet QSB proofs, Signet sweeps, and test suites." },
  { file: "reproducible-build.md", slug: "reproducible-build", category: "Guides & Security", title: "Reproducible Builds (Guix)", summary: "Build Mastercoin Core reproducibly with Guix and verify multi-target SHA-256 attestations." },
  { file: "SECURITY-REVIEW-CHECKLIST.md", slug: "security-review-checklist", category: "Guides & Security", title: "Security Review Checklist", summary: "Adversarial checklist for reviewers auditing consensus, cryptographic, and wallet PRs." },
  { file: "FIRST-PR.md", slug: "first-pr", category: "Guides & Security", title: "Your First PR", summary: "Practical onboarding guide to building, testing, and submitting a signed DCO pull request." },
];

const FILE_TO_SLUG = new Map(CATALOG.map((d) => [d.file, d.slug]));
const CATEGORIES = [
  "Protocol & Consensus",
  "Privacy & Post-Quantum",
  "Roadmap, Pegs & Commerce",
  "Guides & Security",
];

function esc(s) {
  return String(s)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function slugify(text, seen) {
  const base = text
    .toLowerCase()
    .replace(/`[^`]*`/g, (m) => m.slice(1, -1))
    .replace(/[^a-z0-9\s-]/g, "")
    .trim()
    .replace(/\s+/g, "-")
    .replace(/-+/g, "-") || "section";
  const count = seen.get(base) || 0;
  seen.set(base, count + 1);
  return count === 0 ? base : `${base}-${count}`;
}

function safeHref(raw) {
  const href = raw.trim();
  if (/^(javascript|vbscript|data):/i.test(href)) return "#";
  if (/^https?:\/\//i.test(href) || /^mailto:/i.test(href) || href.startsWith("#")) return href;
  const [target, frag] = href.split("#");
  const clean = target.replace(/^\.\//, "");
  if (FILE_TO_SLUG.has(clean)) {
    return `/docs/${FILE_TO_SLUG.get(clean)}.html${frag ? "#" + frag : ""}`;
  }
  if (clean.startsWith("../")) {
    const resolved = path.posix.normalize(path.posix.join("doc/mastercoin", clean));
    return `https://github.com/mastercoin-MSC/mastercoin-core/blob/main/${resolved}${frag ? "#" + frag : ""}`;
  }
  if (clean) {
    return `${GITHUB_DOC_BASE}${clean}${frag ? "#" + frag : ""}`;
  }
  return "#";
}

function renderInline(src) {
  const tokens = [];
  const stash = (html) => {
    const id = `\u0000${tokens.length}\u0000`;
    tokens.push(html);
    return id;
  };
  let s = String(src);
  // Stash inline code first so markdown inside code isn't interpreted.
  s = s.replace(/`([^`]+)`/g, (_, code) => stash(`<code>${esc(code)}</code>`));
  // Stash markdown images as plain alt links (keeps strict img-src 'self').
  s = s.replace(/!\[([^\]]*)\]\(([^)\s]+)(?:\s+"[^"]*")?\)/g, (_, alt, url) =>
    stash(`<a href="${esc(safeHref(url))}">${esc(alt || url)}</a>`)
  );
  // Stash markdown links.
  s = s.replace(/\[([^\]]+)\]\(([^)\s]+)(?:\s+"[^"]*")?\)/g, (_, label, url) => {
    const href = safeHref(url);
    const ext = /^https?:\/\//i.test(href) ? ' target="_blank" rel="noopener"' : "";
    return stash(`<a href="${esc(href)}"${ext}>${renderInline(label)}</a>`);
  });
  // Escape remaining text.
  s = esc(s);
  // Bold, italic, strikethrough.
  s = s.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
  s = s.replace(/__([^_]+)__/g, "<strong>$1</strong>");
  s = s.replace(/~~([^~]+)~~/g, "<del>$1</del>");
  s = s.replace(/(^|[\s(])\*([^*\n]+)\*(?=[\s).,;:!?]|$)/g, "$1<em>$2</em>");
  // Restore stashed tokens (nested tokens supported).
  let prev;
  do {
    prev = s;
    s = s.replace(/\u0000(\d+)\u0000/g, (_, i) => tokens[Number(i)]);
  } while (s !== prev);
  return s;
}

function isTableSeparator(line) {
  return /^\s*\|?\s*:?-{3,}:?\s*(\|\s*:?-{3,}:?\s*)+\|?\s*$/.test(line);
}

function splitTableRow(line) {
  return line
    .trim()
    .replace(/^\|/, "")
    .replace(/\|$/, "")
    .split("|")
    .map((c) => c.trim());
}

function renderMarkdown(md) {
  const lines = md.replace(/\r\n/g, "\n").split("\n");
  const out = [];
  const toc = [];
  const seenSlugs = new Map();
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];

    // Blank line
    if (!line.trim()) {
      i += 1;
      continue;
    }

    // Fenced code block
    const fence = line.match(/^```([\w.+-]*)\s*$/);
    if (fence) {
      const lang = fence[1] || "";
      const buf = [];
      i += 1;
      while (i < lines.length && !/^```\s*$/.test(lines[i])) {
        buf.push(lines[i]);
        i += 1;
      }
      i += 1;
      const badge = lang ? `<div class="doc-code-lang">${esc(lang)}</div>` : "";
      out.push(`<div class="doc-code-wrap">${badge}<pre><code>${esc(buf.join("\n"))}</code></pre></div>`);
      continue;
    }

    // Heading
    const h = line.match(/^(#{1,5})\s+(.*?)\s*#*\s*$/);
    if (h) {
      const level = h[1].length;
      const rawText = h[2];
      const plain = rawText.replace(/`([^`]*)`/g, "$1").replace(/\[([^\]]+)\]\([^)]+\)/g, "$1").replace(/[*_~]/g, "").trim();
      const id = slugify(plain, seenSlugs);
      if (level === 2 || level === 3) toc.push({ level, id, text: plain });
      const anchor =
        level === 2 || level === 3
          ? ` <a class="doc-h-anchor" href="#${esc(id)}" aria-label="Permalink to ${esc(plain)}">#</a>`
          : "";
      out.push(`<h${level} id="${esc(id)}">${renderInline(rawText)}${anchor}</h${level}>`);
      i += 1;
      continue;
    }

    // Horizontal rule
    if (/^\s*(?:---+|===+|\*\*\*+)\s*$/.test(line)) {
      out.push("<hr />");
      i += 1;
      continue;
    }

    // Blockquote
    if (/^\s*>/.test(line)) {
      const buf = [];
      while (i < lines.length && /^\s*>/.test(lines[i])) {
        buf.push(lines[i].replace(/^\s*>\s?/, ""));
        i += 1;
      }
      out.push(`<blockquote><p>${buf.map((b) => renderInline(b)).join("<br />")}</p></blockquote>`);
      continue;
    }

    // GFM table
    if (line.includes("|") && i + 1 < lines.length && isTableSeparator(lines[i + 1])) {
      const head = splitTableRow(line);
      i += 2;
      const rows = [];
      while (i < lines.length && lines[i].trim() && lines[i].includes("|")) {
        rows.push(splitTableRow(lines[i]));
        i += 1;
      }
      const th = head.map((c) => `<th>${renderInline(c)}</th>`).join("");
      const trs = rows
        .map((r) => `<tr>${head.map((_, idx) => `<td>${renderInline(r[idx] || "")}</td>`).join("")}</tr>`)
        .join("\n");
      out.push(`<div class="table-scroll"><table><thead><tr>${th}</tr></thead><tbody>${trs}</tbody></table></div>`);
      continue;
    }

    // Unordered list
    if (/^\s*[-*+]\s+/.test(line)) {
      const items = [];
      while (i < lines.length && /^\s*[-*+]\s+/.test(lines[i])) {
        let itemText = lines[i].replace(/^\s*[-*+]\s+/, "");
        i += 1;
        while (i < lines.length && /^\s{2,}\S/.test(lines[i]) && !/^\s*[-*+]\s+/.test(lines[i])) {
          itemText += " " + lines[i].trim();
          i += 1;
        }
        items.push(`<li>${renderInline(itemText)}</li>`);
      }
      out.push(`<ul>${items.join("")}</ul>`);
      continue;
    }

    // Ordered list
    if (/^\s*\d+\.\s+/.test(line)) {
      const items = [];
      while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
        let itemText = lines[i].replace(/^\s*\d+\.\s+/, "");
        i += 1;
        while (i < lines.length && /^\s{2,}\S/.test(lines[i]) && !/^\s*\d+\.\s+/.test(lines[i])) {
          itemText += " " + lines[i].trim();
          i += 1;
        }
        items.push(`<li>${renderInline(itemText)}</li>`);
      }
      out.push(`<ol>${items.join("")}</ol>`);
      continue;
    }

    // Paragraph
    const pBuf = [];
    while (
      i < lines.length &&
      lines[i].trim() &&
      !/^```/.test(lines[i]) &&
      !/^#{1,5}\s+/.test(lines[i]) &&
      !/^\s*>/.test(lines[i]) &&
      !/^\s*[-*+]\s+/.test(lines[i]) &&
      !/^\s*\d+\.\s+/.test(lines[i]) &&
      !/^\s*(?:---+|===+|\*\*\*+)\s*$/.test(lines[i]) &&
      !(lines[i].includes("|") && i + 1 < lines.length && isTableSeparator(lines[i + 1]))
    ) {
      pBuf.push(lines[i].trim());
      i += 1;
    }
    out.push(`<p>${renderInline(pBuf.join(" "))}</p>`);
  }

  return { html: out.join("\n"), toc };
}

function headerHtml() {
  return `<header class="nav-wrap">
    <div class="container">
      <nav class="nav" aria-label="Primary navigation">
        <a class="brand" href="/">
          <span class="brand-mark"><img src="/logo.svg" alt="Mastercoin emblem" width="32" height="32" /></span>
          <span>Mastercoin</span>
        </a>
        <div class="nav-links">
          <a href="/docs/" aria-current="page">Docs</a>
          <a href="/updates/">Updates</a>
          <a href="/download.html">Download</a>
          <a href="/security.html">Security</a>
          <a href="/contribute.html">Contribute</a>
          <a href="https://signet.mastercoin.org/">Signet</a>
        </div>
        <div class="nav-actions">
          <button type="button" class="icon-btn" id="btn-theme" aria-label="Switch color theme" title="Switch color theme">
            <svg class="icon-sun" viewBox="0 0 24 24" width="17" height="17" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <circle cx="12" cy="12" r="4"></circle>
              <path d="M12 2.5v2M12 19.5v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2.5 12h2M19.5 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"></path>
            </svg>
            <svg class="icon-moon" viewBox="0 0 24 24" width="17" height="17" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round" aria-hidden="true">
              <path d="M15.2 3.2A8.8 8.8 0 1 0 20.8 15 7 7 0 0 1 15.2 3.2z"></path>
            </svg>
          </button>
          <a class="btn btn-primary btn-wallet-nav" href="https://wallet.mastercoin.org/">Open Wallet</a>
          <button type="button" class="icon-btn menu-toggle" id="btn-menu" aria-label="Toggle menu" aria-expanded="false" aria-controls="mobile-drawer">
            <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true">
              <path d="M4 7h16M4 12h16M4 17h16"></path>
            </svg>
          </button>
        </div>
      </nav>
    </div>
    <div class="mobile-drawer" id="mobile-drawer">
      <a href="/">Overview</a>
      <a href="/docs/">Docs &amp; Specs</a>
      <a href="/updates/">Updates</a>
      <a href="/download.html">Download</a>
      <a href="/security.html">Security &amp; PGP</a>
      <a href="/integrate.html">Integrate</a>
      <a href="/contribute.html">Contribute</a>
      <a href="/contributors.html">Hall of Contributors</a>
      <a href="/status.html">Live Status</a>
      <span class="mobile-drawer-sep">Apps &amp; Live Networks</span>
      <a href="https://wallet.mastercoin.org/">Web Wallet →</a>
      <a href="https://signet.mastercoin.org/faucet">Signet Faucet →</a>
      <a href="https://signet.mastercoin.org/">Signet Verifier →</a>
      <a href="https://records-demo.mastercoin.org/">Record Vault Demo →</a>
    </div>
  </header>`;
}

function footerHtml() {
  return `<footer>
    <div class="container">
      <div class="footer-grid">
        <div>
          <div class="brand footer-brand">
            <span class="brand-mark"><img src="/logo.svg" alt="Mastercoin emblem" width="28" height="28" /></span>
            <span>Mastercoin</span>
          </div>
          <p class="footer-copy">
            Bitcoin's original token protocol (founded 2013, formerly Omni Layer). Maintained in the open with MIT-licensed C++ consensus and zero-dependency Rust tooling.
          </p>
          <div class="footer-social">
            <a class="footer-social-link" href="https://github.com/mastercoin-MSC" target="_blank" rel="noopener" aria-label="Mastercoin on GitHub">
              <svg viewBox="0 0 24 24" width="18" height="18" fill="currentColor" aria-hidden="true"><path d="M12 .5a12 12 0 0 0-3.79 23.39c.6.11.82-.26.82-.58v-2.04c-3.34.73-4.04-1.61-4.04-1.61-.55-1.39-1.34-1.76-1.34-1.76-1.09-.75.08-.73.08-.73 1.2.09 1.84 1.24 1.84 1.24 1.07 1.84 2.81 1.31 3.5 1 .11-.78.42-1.31.76-1.61-2.66-.3-5.47-1.33-5.47-5.93 0-1.31.47-2.38 1.24-3.22-.13-.3-.54-1.52.12-3.18 0 0 1.01-.32 3.3 1.23a11.5 11.5 0 0 1 6 0c2.29-1.55 3.3-1.23 3.3-1.23.66 1.66.25 2.88.12 3.18.77.84 1.24 1.91 1.24 3.22 0 4.61-2.81 5.63-5.48 5.92.43.37.81 1.1.81 2.22v3.29c0 .32.22.7.82.58A12 12 0 0 0 12 .5z"/></svg>
            </a>
            <a class="footer-social-link" href="https://discord.gg/MDj3gHpMA9" target="_blank" rel="noopener" aria-label="Mastercoin Discord">
              <svg viewBox="0 0 24 24" width="18" height="18" fill="currentColor" aria-hidden="true"><path d="M20.32 4.37A19.8 19.8 0 0 0 15.43 2.85a.07.07 0 0 0-.08.04c-.21.38-.44.87-.61 1.25a18.3 18.3 0 0 0-5.49 0 12.6 12.6 0 0 0-.62-1.25.08.08 0 0 0-.08-.04A19.7 19.7 0 0 0 3.68 4.37a.07.07 0 0 0-.03.03C.53 9.05-.32 13.58.1 18.06a.08.08 0 0 0 .03.06 19.9 19.9 0 0 0 5.99 3.03.08.08 0 0 0 .08-.03c.46-.63.87-1.3 1.23-1.99a.08.08 0 0 0-.04-.11 13.1 13.1 0 0 1-1.87-.89.08.08 0 0 1-.01-.13c.13-.09.25-.19.37-.29a.07.07 0 0 1 .08-.01c3.93 1.79 8.18 1.79 12.06 0a.07.07 0 0 1 .08.01c.12.1.25.2.37.29a.08.08 0 0 1-.01.13c-.6.35-1.22.64-1.87.89a.08.08 0 0 0-.04.11c.36.7.77 1.36 1.22 1.99a.08.08 0 0 0 .08.03 19.8 19.8 0 0 0 6-3.03.08.08 0 0 0 .03-.06c.5-5.18-.84-9.68-3.55-13.66a.06.06 0 0 0-.03-.03zM8.02 15.33c-1.18 0-2.16-1.08-2.16-2.42 0-1.33.96-2.42 2.16-2.42 1.21 0 2.18 1.1 2.16 2.42 0 1.34-.96 2.42-2.16 2.42zm7.97 0c-1.18 0-2.16-1.08-2.16-2.42 0-1.33.96-2.42 2.16-2.42 1.21 0 2.18 1.1 2.16 2.42 0 1.34-.95 2.42-2.16 2.42z"/></svg>
            </a>
          </div>
        </div>
        <div class="footer-cols">
          <div class="footer-col">
            <h4>Site</h4>
            <a href="/docs/">Docs &amp; Specs</a>
            <a href="/updates/">Updates</a>
            <a href="/download.html">Download</a>
            <a href="/security.html">Security &amp; PGP</a>
            <a href="/status.html">Live Status</a>
          </div>
          <div class="footer-col">
            <h4>Build</h4>
            <a href="/contribute.html">Contribute</a>
            <a href="/integrate.html">Integrate</a>
            <a href="/contributors.html">Hall of Contributors</a>
            <a href="https://github.com/mastercoin-MSC/mastercoin-core" target="_blank" rel="noopener">GitHub</a>
            <a href="https://github.com/mastercoin-MSC/mastercoin-core/releases" target="_blank" rel="noopener">Releases</a>
          </div>
          <div class="footer-col">
            <h4>Live Apps</h4>
            <a href="https://wallet.mastercoin.org/">Web Wallet</a>
            <a href="https://signet.mastercoin.org/">Signet Verifier</a>
            <a href="https://signet.mastercoin.org/faucet">Signet Faucet</a>
            <a href="https://records-demo.mastercoin.org/">Records Demo</a>
            <a href="/updates/feed.xml">Atom Feed</a>
          </div>
        </div>
      </div>
      <div class="footer-bottom">
        <span>© 2013–2027 Mastercoin Core contributors · MIT License · Zero analytics or trackers.</span>
        <a href="#top">Back to top ↑</a>
      </div>
    </div>
  </footer>`;
}

function pageShell({ title, description, canonicalUrl, body }) {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover" />
  <title>${esc(title)}</title>
  <meta name="description" content="${esc(description)}" />
  <meta name="theme-color" content="#005b99" />
  <meta name="color-scheme" content="light dark" />
  <meta name="referrer" content="no-referrer" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'" />
  <script src="/theme-init.js"></script>
  <link rel="canonical" href="${esc(canonicalUrl)}" />
  <meta property="og:type" content="article" />
  <meta property="og:site_name" content="Mastercoin" />
  <meta property="og:title" content="${esc(title)}" />
  <meta property="og:description" content="${esc(description)}" />
  <meta property="og:url" content="${esc(canonicalUrl)}" />
  <meta property="og:image" content="https://mastercoin.org/og/docs.png" />
  <meta property="og:image:width" content="1200" />
  <meta property="og:image:height" content="630" />
  <meta name="twitter:card" content="summary_large_image" />
  <meta name="twitter:title" content="${esc(title)}" />
  <meta name="twitter:description" content="${esc(description)}" />
  <meta name="twitter:image" content="https://mastercoin.org/og/docs.png" />
  <link rel="alternate" type="application/atom+xml" title="Mastercoin Updates" href="/updates/feed.xml" />
  <link rel="apple-touch-icon" href="/logo-256.png" />
  <link rel="icon" href="/favicon.svg" type="image/svg+xml" />
  <link rel="stylesheet" href="/styles.css?v=${ASSET_VER}" />
  <link rel="stylesheet" href="/docs/docs.css?v=${DOCS_ASSET_VER}" />
</head>
<body>
${headerHtml()}
  <main id="top">
${body}
  </main>
${footerHtml()}
  <script src="/updates/theme.js?v=${ASSET_VER}"></script>
  <script src="/ux.js?v=${DOCS_ASSET_VER}"></script>
  <script src="/docs/docs.js?v=${DOCS_ASSET_VER}"></script>
</body>
</html>
`;
}

function sidebarNavHtml(activeSlug) {
  return CATEGORIES.map((cat) => {
    const links = CATALOG.filter((d) => d.category === cat)
      .map((d) => {
        const cur = d.slug === activeSlug ? ' aria-current="page"' : "";
        return `<li><a href="/docs/${esc(d.slug)}.html"${cur}>${esc(d.title)}</a></li>`;
      })
      .join("\n");
    return `<div class="doc-nav-group"><p class="doc-nav-cat">${esc(cat)}</p><ul>${links}</ul></div>`;
  }).join("\n");
}

function buildDocs() {
  const outputs = new Map();
  const renderedMeta = [];

  for (let idx = 0; idx < CATALOG.length; idx += 1) {
    const entry = CATALOG[idx];
    const srcPath = path.join(DOCS_SRC_DIR, entry.file);
    const md = fs.readFileSync(srcPath, "utf8");
    const words = md.trim().split(/\s+/).filter(Boolean).length;
    const mins = Math.max(1, Math.round(words / 220));
    renderedMeta.push({ ...entry, mins });

    const { html, toc } = renderMarkdown(md);
    const prev = idx > 0 ? CATALOG[idx - 1] : null;
    const next = idx < CATALOG.length - 1 ? CATALOG[idx + 1] : null;

    const navGroups = sidebarNavHtml(entry.slug);
    const sidebarBlock = `<aside class="doc-sidebar" aria-label="All documentation"><p class="doc-toc-title">All Docs (${CATALOG.length})</p>${navGroups}</aside>`;

    const tocItems = toc.slice(0, 40)
      .map((t) => `<li><a href="#${esc(t.id)}"${t.level === 3 ? ' class="doc-toc-h3"' : ""}>${esc(t.text)}</a></li>`)
      .join("\n");
    const tocBlock = tocItems
      ? `<aside class="doc-toc" aria-label="On this page"><p class="doc-toc-title">On this page</p><ul>${tocItems}</ul></aside>`
      : "";

    const mobileBrowse = `<details class="doc-mobile-drawer doc-mobile-browse"><summary>Browse all ${CATALOG.length} docs</summary><div class="doc-mobile-panel">${navGroups}</div></details>`;
    const mobileToc = tocItems
      ? `<details class="doc-mobile-drawer doc-mobile-toc"><summary>On this page (${Math.min(toc.length, 40)})</summary><div class="doc-mobile-panel"><ul>${tocItems}</ul></div></details>`
      : "";
    const mobileControls = `<div class="doc-mobile-controls">${mobileToc}${mobileBrowse}</div>`;

    const pager = `<nav class="doc-pager" aria-label="Adjacent documents">
      ${prev ? `<a class="doc-pager-link" href="/docs/${esc(prev.slug)}.html"><span class="doc-pager-label">← Previous</span><span class="doc-pager-title">${esc(prev.title)}</span></a>` : `<span></span>`}
      ${next ? `<a class="doc-pager-link doc-pager-next" href="/docs/${esc(next.slug)}.html"><span class="doc-pager-label">Next →</span><span class="doc-pager-title">${esc(next.title)}</span></a>` : `<span></span>`}
    </nav>`;

    const body = `    <div class="container doc-container">
      <div class="doc-layout">
${sidebarBlock}
        <article class="doc-article">
          <nav class="doc-crumb" aria-label="Breadcrumb">
            <a href="/">mastercoin.org</a><span>/</span><a href="/docs/">Docs</a><span>/</span><span>${esc(entry.category)}</span>
          </nav>
          <div class="doc-meta-bar">
            <span><strong>${esc(entry.category)}</strong></span>
            <span>~${mins} min read</span>
            <a href="${esc(GITHUB_DOC_BASE + entry.file)}" target="_blank" rel="noopener">Source on GitHub →</a>
          </div>
${mobileControls}
          <div class="doc-body">
${html}
          </div>
${pager}
        </article>
${tocBlock}
      </div>
    </div>`;

    outputs.set(
      `${entry.slug}.html`,
      pageShell({
        title: `${entry.title} — Mastercoin Docs`,
        description: entry.summary,
        canonicalUrl: `https://mastercoin.org/docs/${entry.slug}.html`,
        body,
      })
    );
  }

  // Index page
  const catPills = [
    `<button type="button" class="docs-cat-pill is-active" data-cat="all" aria-pressed="true">All (${CATALOG.length})</button>`,
    ...CATEGORIES.map((cat) => {
      const count = renderedMeta.filter((m) => m.category === cat).length;
      return `<button type="button" class="docs-cat-pill" data-cat="${esc(cat)}" aria-pressed="false">${esc(cat)} (${count})</button>`;
    }),
  ].join("\n          ");

  const catHtml = CATEGORIES.map((cat) => {
    const items = renderedMeta.filter((m) => m.category === cat);
    const cards = items
      .map(
        (m) => `<a class="doc-card" data-cat="${esc(cat)}" href="/docs/${esc(m.slug)}.html">
          <h3>${esc(m.title)}</h3>
          <p>${esc(m.summary)}</p>
          <div class="doc-card-meta"><span>${esc(m.file)}</span><span>~${m.mins} min</span></div>
        </a>`
      )
      .join("\n");
    return `<section class="docs-cat" data-cat="${esc(cat)}"><h2>${esc(cat)}</h2><div class="docs-grid">${cards}</div></section>`;
  }).join("\n");

  const indexBody = `    <section class="page-hero">
      <div class="container">
        <p class="kicker">Protocol Documentation · ${CATALOG.length} Rendered Specs</p>
        <h1>Mastercoin Docs &amp; Specifications</h1>
        <p class="page-hero-lede">
          Core specifications, post-quantum cryptography designs, roadmap records, and builder guides rendered directly from <code>doc/mastercoin/</code> on GitHub.
        </p>
        <div class="docs-search-wrap">
          <label class="sr-only" for="docs-filter">Filter specifications and guides</label>
          <input class="docs-search" id="docs-filter" type="search" placeholder="Filter docs (e.g. STARK, QSB, msc1, fees, BitVM, Guix)…" autocomplete="off" />
        </div>
        <div class="docs-cats-bar" role="group" aria-label="Filter by category">
          ${catPills}
        </div>
        <p class="docs-count" id="docs-count" aria-live="polite">Showing ${CATALOG.length} of ${CATALOG.length} specifications</p>
      </div>
    </section>
    <div class="container">
${catHtml}
      <p class="docs-empty" id="docs-empty" hidden>No documents match that filter. Clear the search box or select All to see all ${CATALOG.length} specifications.</p>
      <div class="page-actions">
        <a class="btn btn-ghost" href="https://github.com/mastercoin-MSC/mastercoin-core/tree/main/doc/mastercoin" target="_blank" rel="noopener">Browse full doc/mastercoin/ archive on GitHub →</a>
      </div>
    </div>`;

  outputs.set(
    "index.html",
    pageShell({
      title: "Docs & Specifications — Mastercoin",
      description: "Rendered Mastercoin protocol specifications, msc1 address formats, Plonky3 STARKs, QSB adoption, BitVM, and builder guides.",
      canonicalUrl: "https://mastercoin.org/docs/",
      body: indexBody,
    })
  );

  return outputs;
}

const outputs = buildDocs();
if (CHECK_ONLY) {
  let stale = 0;
  for (const [name, expected] of outputs) {
    const fp = path.join(DOCS_OUT_DIR, name);
    if (!fs.existsSync(fp) || fs.readFileSync(fp, "utf8") !== expected) {
      console.error(`stale or missing: web/mastercoin-org/public/docs/${name}`);
      stale += 1;
    }
  }
  if (stale > 0) process.exit(1);
  console.log(`build-docs --check: OK (${outputs.size} files up to date)`);
} else {
  fs.mkdirSync(DOCS_OUT_DIR, { recursive: true });
  for (const [name, content] of outputs) {
    fs.writeFileSync(path.join(DOCS_OUT_DIR, name), content, "utf8");
  }
  console.log(`Generated ${outputs.size} docs pages into ${DOCS_OUT_DIR}`);
}
