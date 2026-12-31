import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SITE_DIR = path.resolve(__dirname, "..");
const PUBLIC_DIR = path.join(SITE_DIR, "public");
const INDEX_HTML = path.join(PUBLIC_DIR, "index.html");
const HOMEPAGE_CSS = path.join(PUBLIC_DIR, "homepage.css");
const HOMEPAGE_JS = path.join(PUBLIC_DIR, "homepage.js");
const THEME_INIT = path.join(PUBLIC_DIR, "theme-init.js");

const html = fs.readFileSync(INDEX_HTML, "utf8");
const css = fs.readFileSync(HOMEPAGE_CSS, "utf8");
const js = fs.readFileSync(HOMEPAGE_JS, "utf8");
const themeInit = fs.readFileSync(THEME_INIT, "utf8");

test("homepage assets exist and index.html references them", () => {
  assert.ok(fs.existsSync(HOMEPAGE_CSS), "missing homepage.css");
  assert.ok(fs.existsSync(HOMEPAGE_JS), "missing homepage.js");
  assert.ok(fs.existsSync(THEME_INIT), "missing theme-init.js");
  assert.match(html, /<link rel="stylesheet" href="\/homepage\.css">/);
  assert.match(html, /<script src="\/homepage\.js"><\/script>/);
  assert.match(html, /<script src="\/theme-init\.js"><\/script>/);
});

test("index.html references only existing local files", () => {
  for (const [, href] of html.matchAll(/<(?:a|link|script|img)\b[^>]*?\s(?:href|src)="([^"]+)"/gi)) {
    if (/^(?:[a-z][a-z0-9+.-]*:|\/\/)/i.test(href)) continue;
    const [targetAndQuery, fragment] = href.split("#");
    const target = targetAndQuery.split("?")[0];
    const relative = target === "/" ? "index.html" : target.startsWith("/") ? target.slice(1) : target === "./" ? "index.html" : target;
    const file = relative ? path.join(PUBLIC_DIR, relative) : INDEX_HTML;
    assert.ok(fs.existsSync(file), "index.html: missing local target " + href);
    if (fragment && file.endsWith(".html")) {
      const linked = fs.readFileSync(file, "utf8");
      assert.ok(linked.includes('id="' + fragment + '"'), "index.html: missing fragment " + href);
    }
  }
});

test("homepage keeps strict CSP with no inline style or script", () => {
  assert.match(html, /http-equiv="Content-Security-Policy"/i);
  assert.match(html, /default-src 'self'/);
  assert.match(html, /script-src 'self'/);
  assert.match(html, /style-src 'self'/);
  assert.doesNotMatch(html, /unsafe-inline/i);
  assert.doesNotMatch(html, /<style\b/i);
  assert.doesNotMatch(html, /\sstyle\s*=/i);
  assert.doesNotMatch(html, /<script(?![^>]*\bsrc="\/)[^>]*>/i);
  assert.doesNotMatch(html, /\son[a-z]+\s*=/i);
  assert.doesNotMatch(css, /@import\b/i);
  assert.doesNotMatch(css, /url\(\s*['"]?https?:/i);
});

test("theme toggle wiring uses the shared mastercoin-org-theme key", () => {
  assert.match(themeInit, /mastercoin-org-theme/);
  assert.match(js, /mastercoin-org-theme/);
  assert.match(js, /localStorage\.setItem\(KEY, pref\)/);
  assert.match(js, /data-theme-choice/);
  for (const choice of ["light", "dark", "auto"]) {
    assert.match(html, new RegExp('data-theme-choice="' + choice + '"'));
    assert.match(js, new RegExp('"' + choice + '"'));
  }
  assert.match(js, /prefers-color-scheme: dark/);
  assert.match(css, /\[data-theme="dark"\]/);
});

test("nav links resolve, including Contributors, history and Back to top", () => {
  const nav = html.match(/<nav aria-label="Contents">([\s\S]*?)<\/nav>/)?.[1];
  assert.ok(nav, "missing Contents nav");
  const links = [...nav.matchAll(/<a href="([^"]+)">([^<]+)<\/a>/g)];
  assert.ok(links.length >= 7, "expected at least 7 nav links");
  for (const [, href, label] of links) {
    if (href.startsWith("#")) {
      assert.ok(html.includes('id="' + href.slice(1) + '"'), "nav fragment does not resolve: " + href);
    } else {
      assert.ok(fs.existsSync(path.join(PUBLIC_DIR, href)), "nav target missing: " + href);
    }
    assert.ok(label.trim().length > 0, "nav link has no label: " + href);
  }
  assert.ok(links.some(([, href]) => href === "contributors.html"), "Contributors nav link missing");
  assert.ok(links.some(([, href]) => href === "#history"), "History nav link missing");
  const footer = html.match(/<footer[\s\S]*?<\/footer>/)?.[0];
  assert.ok(footer, "missing footer");
  assert.match(footer, /href="contributors\.html"/);
  assert.match(footer, /<a href="#top">Back to top ↑<\/a>/);
  assert.ok(html.includes('id="top"'), "Back to top target #top missing");
});

test("contribute section keeps GitHub and Discord links", () => {
  const contribute = html.match(/<section[^>]*id="contribute"[\s\S]*?<\/section>/)?.[0];
  assert.ok(contribute, "missing #contribute section");
  assert.match(contribute, /https:\/\/github\.com\/mastercoin-MSC\/mastercoin-core/);
  assert.match(contribute, /https:\/\/discord\.gg\/MDj3gHpMA9/);
  assert.match(contribute, /href="contributors\.html"/);
});

test("signet lookup, copy buttons and click-only height check are wired", () => {
  for (const id of ["lookup-form", "lookup-input", "lookup-kind", "lookup-result", "lookup-submit", "live-check", "live-result", "copy-status"]) {
    assert.ok(html.includes('id="' + id + '"'), "missing #" + id);
    assert.match(js, new RegExp('getElementById\\("' + id + '"\\)'));
  }
  assert.match(html, /data-copy="249498"/);
  assert.match(js, /\[data-copy\]/);
  assert.match(js, /navigator\.clipboard/);
  assert.match(js, /\[data-fill\]/);
  assert.match(js, /signet\.mastercoin\.org\/#\/tx\//);
  assert.match(js, /signet\.mastercoin\.org\/#\/address\//);
  assert.match(js, /mempool\.space\/signet\/api\/block-height\//);
  assert.match(js, /signet-api\.mastercoin\.org\/summary/);
  // Height check and block lookup must only run on click/submit, never on load.
  assert.match(js, /liveButton\.addEventListener\("click"/);
  assert.match(js, /form\.addEventListener\("submit"/);
  assert.doesNotMatch(js, /liveButton\.click\(\)/);
});

test("homepage.css styles the classes and ids used by index.html", () => {
  for (const cls of ["topbar", "sheet", "site", "brand-small", "brand-large", "theme", "front", "mast", "genesis", "lead", "btn", "primary", "lookup-row", "lookup-input-wrap", "data-table", "history-table", "status-table", "status", "live", "demo", "prep", "off", "terms-table", "sources", "copy", "skip", "sr-only", "footer-social", "footer-social-link", "footer-links"]) {
    assert.ok(css.includes("." + cls), "homepage.css missing ." + cls);
  }
  for (const id of ["lookup-input", "lookup-kind"]) {
    assert.ok(css.includes("#" + id), "homepage.css missing #" + id);
  }
  assert.match(css, /position:\s*sticky/);
  assert.match(css, /#0066ac/i);
  assert.match(css, /#0a9fe3/i);
  assert.match(css, /#063b52/i);
});
