import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");
const pub = path.join(root, "public");

const html = fs.readFileSync(path.join(pub, "index.html"), "utf8");
const css = fs.readFileSync(path.join(pub, "styles.css"), "utf8");
const js = fs.readFileSync(path.join(pub, "app.js"), "utf8");

// 1. Sapphire Teal palette & brand harmonization
assert.match(css, /--brand:\s*#063b52/i, "Missing Sapphire Teal --brand token");
assert.match(css, /--brand-2:\s*#0066ac/i, "Missing Sapphire Teal --brand-2 token");
assert.match(css, /\[data-theme="dark"\]/, "Missing dark mode token block");
assert.ok(fs.existsSync(path.join(pub, "logo.svg")), "Missing logo.svg");
assert.ok(fs.existsSync(path.join(pub, "favicon.svg")), "Missing favicon.svg");

// 2. Strict CSP & zero external CDN dependencies
assert.match(html, /Content-Security-Policy/, "Missing CSP meta tag");
assert.match(html, /connect-src 'self' https:\/\/signet-api\.mastercoin\.org/, "CSP must allow signet-api.mastercoin.org");
assert.doesNotMatch(html, /fonts\.googleapis|unpkg\.com|jsdelivr\.net|cdnjs/, "Must have zero external CDN dependencies");

// 3. Required interactive elements & API endpoints
for (const id of ["search-form", "q", "q-kind", "stats", "out", "featured-grid", "btn-theme"]) {
  assert.ok(html.includes(`id="${id}"`), `Missing #${id} in index.html`);
}
assert.match(js, /https:\/\/signet-api\.mastercoin\.org/, "Missing signet-api base URL");
assert.match(js, /\/summary/, "Missing /summary endpoint");
assert.match(js, /\/tx\//, "Missing /tx/ endpoint");
assert.match(js, /\/address\//, "Missing /address/ endpoint");
assert.match(js, /escapeHtml/, "Missing XSS escape helper");

console.log("mastercoin-signet smoke test: PASS");
