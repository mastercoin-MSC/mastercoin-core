import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SITE_DIR = path.resolve(__dirname, "..");
const PUBLIC_DIR = path.join(SITE_DIR, "public");
const SWARM_HTML = path.join(PUBLIC_DIR, "swarm.html");
const SWARM_CSS = path.join(PUBLIC_DIR, "swarm.css");
const SWARM_JS = path.join(PUBLIC_DIR, "swarm.js");

const html = fs.readFileSync(SWARM_HTML, "utf8");
const css = fs.readFileSync(SWARM_CSS, "utf8");
const js = fs.readFileSync(SWARM_JS, "utf8");

const require = createRequire(import.meta.url);
const swarm = require(SWARM_JS);

test("swarm.html enforces strict CSP with zero inline scripts, styles, or event handlers", () => {
  const cspMatch = html.match(/<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]+)"\s*\/?>/i);
  assert.ok(cspMatch, "missing Content-Security-Policy meta tag");
  const csp = cspMatch[1];

  assert.equal(
    csp,
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self' https://api.github.com https://signet-api.mastercoin.org; object-src 'none'; base-uri 'none'; form-action 'none'"
  );
  assert.doesNotMatch(html, /unsafe-inline/i);
  assert.doesNotMatch(html, /<style\b/i);
  assert.doesNotMatch(html, /\sstyle\s*=/i);
  assert.doesNotMatch(html, /\son[a-z]+\s*=/i);
  assert.doesNotMatch(html, /<script(?![^>]*\bsrc="\/)[^>]*>/i);

  const scriptBodies = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/gi)].map((m) => m[1].trim());
  for (const body of scriptBodies) {
    assert.equal(body, "", "inline script body must be empty");
  }

  assert.doesNotMatch(html, /\b(?:src|href)="https?:\/\/[^"]*\.(?:js|css|woff2?|ttf|png|jpg|svg)"/i);
  assert.doesNotMatch(css, /@import\b/i);
  assert.doesNotMatch(css, /url\(\s*['"]?https?:/i);
});

test("swarm.js and swarm.css contain zero DOM injection sinks, eval, or style mutations", () => {
  assert.doesNotMatch(js, /\.innerHTML\b/);
  assert.doesNotMatch(js, /\.outerHTML\b/);
  assert.doesNotMatch(js, /\binsertAdjacentHTML\b/);
  assert.doesNotMatch(js, /\bdocument\.write\b/);
  assert.doesNotMatch(js, /\beval\s*\(/);
  assert.doesNotMatch(js, /\bnew\s+Function\b/);
  assert.doesNotMatch(js, /\.style\./);
  assert.doesNotMatch(js, /\.style\s*\[/);
  assert.doesNotMatch(css, /\burl\(\s*['"]?data:/i);
});

test("swarm.html includes required metadata, Sapphire shell, assets, and valid internal links", () => {
  assert.match(html, /<link rel="canonical" href="https:\/\/mastercoin\.org\/swarm\.html"\s*\/>/);
  assert.match(html, /<meta property="og:title" content="[^"]+"\s*\/>/);
  assert.match(html, /<meta property="og:description" content="[^"]+"\s*\/>/);
  assert.match(html, /<meta property="og:url" content="https:\/\/mastercoin\.org\/swarm\.html"\s*\/>/);
  assert.match(html, /<meta property="og:image" content="https:\/\/mastercoin\.org\/og\/default\.png"\s*\/>/);
  assert.match(html, /<meta name="twitter:card" content="summary_large_image"\s*\/>/);

  assert.match(html, /<script src="\/theme-init\.js"><\/script>/);
  assert.match(html, /<link rel="stylesheet" href="\/styles\.css\?v=20270102e"\s*\/>/);
  assert.match(html, /<link rel="stylesheet" href="\/swarm\.css\?v=20270102a"\s*\/>/);
  assert.match(html, /<script src="\/updates\/theme\.js\?v=20270102c"><\/script>/);
  assert.match(html, /<script src="\/ux\.js\?v=20270102e"><\/script>/);
  assert.match(html, /<script src="\/swarm\.js\?v=20270102a" defer><\/script>/);

  assert.match(html, /class="nav-wrap"/);
  assert.match(html, /id="mobile-drawer"/);
  assert.match(html, /class="footer-social"/);
  assert.match(html, /aria-label="Mastercoin on GitHub"/);
  assert.match(html, /aria-label="Mastercoin Discord"/);

  assert.doesNotMatch(html, /href="\/(?:lab|vault-sim)\.html"/);

  const localHrefs = [...html.matchAll(/href="(\/[^"#?]*)/g)].map((m) => m[1]);
  for (const href of localHrefs) {
    if (href === "/") continue;
    const rel = href.slice(1);
    const candidate = href.endsWith("/")
      ? path.join(PUBLIC_DIR, rel, "index.html")
      : path.join(PUBLIC_DIR, rel);
    assert.ok(fs.existsSync(candidate), "broken local link in swarm.html: " + href);
  }
});

test("classifyPr classifies web/docs, crypto/fund-safety, L1/CI, and 2-min-qa fixtures accurately", () => {
  const web = swarm.classifyPr({
    number: 2001,
    branch: "web/update-landing-copy",
    labels: ["needs-qa", "2-min-qa"],
    title: "web: clarify contributor quickstart copy"
  });
  assert.equal(web.category, "web-docs");
  assert.equal(web.tierLabel, "1-of-1 QA");
  assert.equal(web.requiredVerdicts, 1);
  assert.equal(web.isQuick, true);
  assert.equal(web.needsQa, true);

  const docs = swarm.classifyPr({
    number: 2002,
    branch: "docs/refresh-attack-cards",
    labels: [],
    title: "docs(mastercoin): refresh Round 2 attack cards"
  });
  assert.equal(docs.category, "web-docs");
  assert.equal(docs.requiredVerdicts, 1);
  assert.equal(docs.isQuick, false);

  const crypto = swarm.classifyPr({
    number: 2003,
    branch: "feat/shielded-batch-check",
    labels: ["needs-qa"],
    title: "feat(shielded): verify nullifier bounds in stark batch"
  });
  assert.equal(crypto.category, "crypto");
  assert.equal(crypto.tierLabel, "2-of-2 Distinct-Lineage QA");
  assert.equal(crypto.requiredVerdicts, 2);
  assert.equal(crypto.needsQa, true);

  const walletContrib = swarm.classifyPr({
    number: 1198,
    branch: "feat/contrib-wallet-commerce-bridge",
    labels: ["needs-qa", "2-min-qa"],
    title: "feat(contrib): universal zero-dep Wallet-Commerce Bridge"
  });
  assert.equal(walletContrib.category, "crypto");
  assert.equal(walletContrib.requiredVerdicts, 2);
  assert.equal(walletContrib.isQuick, true);

  const l1 = swarm.classifyPr({
    number: 1273,
    branch: "fix/dex-expired-accept-propertyid-and-desired-btc-bounds",
    labels: [],
    title: "fix(omnicore): fix eraseExpiredAccepts propertyId parsing"
  });
  assert.equal(l1.category, "l1-ci");
  assert.equal(l1.tierLabel, "2-of-2 / Maintainer L1");
  assert.equal(l1.requiredVerdicts, 2);

  const ci = swarm.classifyPr({
    number: 1257,
    branch: "ci/gate-cpp-workflows-by-path",
    labels: [],
    title: "ci: gate Qt, OmniJ, and Linux push workflows on source paths"
  });
  assert.equal(ci.category, "l1-ci");
  assert.equal(ci.requiredVerdicts, 2);
});

test("buildCliCheck and buildAgentPrompt produce isolated, shell-safe QA workflows", () => {
  const sample = {
    number: 1274,
    branch: "feat/batcher-l1-nullifier-reconcile; rm -rf /",
    labels: ["needs-qa", "2-min-qa"],
    title: "feat(batcher): wire STARK-verified Bitcoin L1 MCPT nullifier ingestion"
  };

  const cli = swarm.buildCliCheck(sample);
  assert.match(cli, /^git fetch origin pull\/1274\/head:refs\/heads\/qa-1274 && git worktree add \/tmp\/mc-qa-1274 qa-1274 && cd \/tmp\/mc-qa-1274 && /);
  assert.match(cli, /cargo test --release --manifest-path rust\/Cargo\.toml -p mastercoin-batcher/);
  assert.match(cli, / && cd - && git worktree remove \/tmp\/mc-qa-1274 && git branch -D qa-1274$/);
  assert.doesNotMatch(cli, /rm -rf/);

  const prompt = swarm.buildAgentPrompt(sample);
  assert.match(prompt, /PR #1274/);
  assert.match(prompt, /https:\/\/github\.com\/mastercoin-MSC\/mastercoin-core\/pull\/1274/);
  assert.match(prompt, /\/tmp\/mc-qa-1274/);
  assert.match(prompt, /2-of-2 Distinct-Lineage QA/);
  assert.match(prompt, /mastercoin-batcher/);
  assert.match(prompt, /PASS or BLOCK/);
  assert.match(prompt, /model lineage/i);
  assert.match(prompt, /NEVER_ACTIVATED_BLOCK/);
  assert.match(prompt, /git worktree remove \/tmp\/mc-qa-1274 && git branch -D qa-1274/);
});

test("fallback snapshot contains all 8 merged PRs and 17 prioritized ready PRs", () => {
  const { mergedPrs, readyPrs } = swarm.FALLBACK_SNAPSHOT;
  assert.equal(mergedPrs.length, 8);
  assert.equal(readyPrs.length, 17);

  const expectedMerged = [1238, 1243, 1264, 1255, 1217, 1215, 1212, 1256];
  assert.deepEqual(mergedPrs.map((p) => p.number), expectedMerged);
  for (const pr of mergedPrs) {
    assert.ok(Number.isFinite(Date.parse(pr.merged_at)), "invalid merged_at on #" + pr.number);
    assert.ok(pr.title.length > 10);
  }

  const expectedReady = [
    1263, 1260, 1247, 1239, 1198, 1197, 1196,
    1262, 1074, 967, 965, 959, 954,
    1274, 1273, 1272, 1257
  ];
  assert.deepEqual(readyPrs.map((p) => p.number), expectedReady);
  assert.equal(new Set(readyPrs.map((p) => p.number)).size, 17);

  const sorted = swarm.sortPrs(readyPrs.slice().reverse());
  const quickCount = sorted.filter((p) => swarm.classifyPr(p).isQuick).length;
  const needsCount = sorted.filter((p) => swarm.classifyPr(p).needsQa).length;
  assert.equal(quickCount, 7);
  assert.equal(needsCount, 13);
  assert.deepEqual(sorted.slice(0, 7).map((p) => p.number), [1263, 1260, 1247, 1239, 1198, 1197, 1196]);
  assert.deepEqual(sorted.slice(7, 13).map((p) => p.number), [1262, 1074, 967, 965, 959, 954]);
  assert.deepEqual(sorted.slice(13).map((p) => p.number), [1274, 1273, 1272, 1257]);

  const counts = { crypto: 0, "web-docs": 0, "l1-ci": 0 };
  for (const pr of readyPrs) {
    counts[swarm.classifyPr(pr).category] += 1;
  }
  assert.deepEqual(counts, { crypto: 12, "web-docs": 2, "l1-ci": 3 });

  assert.equal(swarm.ATOM_FEEDS.length, 3);
  assert.ok(swarm.ATOM_FEEDS.some((f) => f.url === "https://mastercoin.org/updates/feed.xml"));
  assert.ok(swarm.ATOM_FEEDS.some((f) => f.url === "https://github.com/mastercoin-MSC/mastercoin-core/commits/main.atom"));
  assert.ok(swarm.ATOM_FEEDS.some((f) => f.url === "https://github.com/mastercoin-MSC/mastercoin-core/releases.atom"));
  assert.match(swarm.ATTACK_CARD_PROMPT, /doc\/mastercoin\/ATTACK-CARDS\.md/);
});
