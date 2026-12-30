import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SITE_DIR = path.resolve(__dirname, "..");
const PUBLIC_DIR = path.join(SITE_DIR, "public");
const CONTRIBUTORS_HTML = path.join(PUBLIC_DIR, "contributors.html");
const INDEX_HTML = path.join(PUBLIC_DIR, "index.html");
const GENERATOR = path.join(SITE_DIR, "scripts", "generate-contributors.mjs");

const html = fs.readFileSync(CONTRIBUTORS_HTML, "utf8");
const indexHtml = fs.readFileSync(INDEX_HTML, "utf8");

test("contributors.html keeps strict CSP with zero inline scripts/styles and zero network requests on load", () => {
  assert.match(html, /http-equiv="Content-Security-Policy"/i);
  assert.match(html, /default-src 'self'/);
  assert.match(html, /script-src 'self'/);
  assert.match(html, /style-src 'self'/);
  assert.doesNotMatch(html, /unsafe-inline/i);
  assert.doesNotMatch(html, /<style\b/i);
  assert.doesNotMatch(html, /<script(?![^>]*\bsrc="\/)[^>]*>/i);
  assert.doesNotMatch(html, /\b(?:src|href)="https?:\/\/[^"]*\.(?:js|css|woff2?|ttf|png|jpg|svg)"/i);
});

test("build-time generator --check passes", () => {
  execFileSync(process.execPath, [GENERATOR, "--check"], { stdio: "pipe" });
});

test("no commit counts appear anywhere on contributors.html", () => {
  assert.doesNotMatch(html, /\b\d[\d,]*\s+commits?\b/i);
});

test("special shout-out and required 'With thanks' entries are present without voantony", () => {
  const withThanksMatch = html.match(/<section id="with-thanks"[\s\S]*?<\/section>/);
  assert.ok(withThanksMatch, "missing #with-thanks section");
  const withThanks = withThanksMatch[0];

  // Special shout-out (Amendment 3)
  assert.match(withThanks, /David Johnston/);
  assert.match(withThanks, /Bernardo/);
  assert.match(withThanks, /981,797/);
  assert.match(withThanks, /QSB/);
  assert.match(withThanks, /Signet/i);

  // Featured honor entries (Original + Amendment 2)
  for (const name of [
    "Willett",
    "dexX7",
    "zathras-crypto",
    "Bushstar",
    "msgilligan",
    "Germán Ferreyra",
    "germanf",
    "Adam Chamely",
    "hypothesis-next",
  ]) {
    assert.ok(withThanks.includes(name), `expected ${name} in #with-thanks`);
  }

  // Amendment 1: Do NOT feature voantony / Antony Vo in "With thanks"
  assert.doesNotMatch(withThanks, /voantony|Antony Vo/i);
});

test("'Everyone who has contributed' separates v2 and Omni eras, lists voantony as maintainer only, and credits Bitcoin Core upstream", () => {
  const everyoneMatch = html.match(/<section id="everyone"[\s\S]*?<\/section>/);
  assert.ok(everyoneMatch, "missing #everyone section");
  const everyone = everyoneMatch[0];

  assert.match(everyone, /Mastercoin v2/);
  assert.match(everyone, /Omni Layer \/ Omni Core era/);
  assert.match(everyone, /https:\/\/github\.com\/voantony[^>]*>Antony Vo <span class="contrib-role">\(maintainer\)<\/span>/);
  assert.match(everyone, /Bitcoin Core/);
  assert.match(everyone, /https:\/\/github\.com\/bitcoin\/bitcoin\/graphs\/contributors/);
});

test("homepage links to /contributors.html from History/Heritage section and footer", () => {
  const historyOrStatus =
    indexHtml.match(/<section id="history"[\s\S]*?<\/section>/) ||
    indexHtml.match(/<section[^>]*id="status"[\s\S]*?<\/section>/);
  assert.ok(historyOrStatus, "missing #history or #status section in index.html");
  assert.match(historyOrStatus[0], /href="\/contributors\.html"[^>]*>contributors<\/a>/i);

  const footerMatch = indexHtml.match(/<footer[\s\S]*?<\/footer>/);
  assert.ok(footerMatch, "missing <footer> in index.html");
  assert.match(footerMatch[0], /href="\/contributors\.html"/i);
});
