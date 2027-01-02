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

// 1. Enterprise Obsidian & Sapphire palette & brand harmonization
assert.match(css, /--brand:\s*#005b99/i, "Missing Enterprise Sapphire --brand token");
assert.match(css, /--brand-2:\s*#0a78c4/i, "Missing Enterprise Sapphire --brand-2 token");
assert.match(css, /--radius-sm:\s*4px/i, "Missing sharp architectural --radius-sm token");
assert.match(css, /\[data-theme="dark"\]/, "Missing dark mode token block");
assert.ok(fs.existsSync(path.join(pub, "logo.svg")), "Missing logo.svg");
assert.ok(fs.existsSync(path.join(pub, "favicon.svg")), "Missing favicon.svg");

// 2. Strict CSP & zero external CDN dependencies
assert.match(html, /Content-Security-Policy/, "Missing CSP meta tag");
assert.match(html, /connect-src 'self' https:\/\/signet-api\.mastercoin\.org/, "CSP must allow signet-api.mastercoin.org");
assert.doesNotMatch(html, /fonts\.googleapis|unpkg\.com|jsdelivr\.net|cdnjs/, "Must have zero external CDN dependencies");

// 3. Required interactive elements & API endpoints
for (const id of [
  "search-form",
  "q",
  "q-kind",
  "stats",
  "out",
  "featured-grid",
  "btn-theme",
  "musd-sandbox",
  "peg-regime-badge",
  "peg-presets",
  "peg-sim-results",
  "peg-bond-btc",
  "peg-price-usd",
  "peg-supply-usd",
]) {
  assert.ok(html.includes(`id="${id}"`), `Missing #${id} in index.html`);
}
assert.match(js, /https:\/\/signet-api\.mastercoin\.org/, "Missing signet-api base URL");
assert.match(js, /\/summary/, "Missing /summary endpoint");
assert.match(js, /\/tx\//, "Missing /tx/ endpoint");
assert.match(js, /\/address\//, "Missing /address/ endpoint");
assert.match(js, /escapeHtml/, "Missing XSS escape helper");
assert.match(js, /initPegSimulator/, "Missing mUSD Phase B peg simulator in app.js");
assert.match(js, /renderMcpr1Card/, "Missing MCPR1 Proof-of-Reserve card renderer in app.js");
assert.match(js, /renderPegCard/, "Missing Pegged Currency card renderer in app.js");

// 4. Featured GitHub documentation references
assert.match(
  js,
  /https:\/\/github\.com\/mastercoin-MSC\/mastercoin-core\/blob\/main\/doc\/mastercoin/,
  "Missing GitHub doc/mastercoin base URL in app.js"
);
for (const doc of [
  "PRIVACY-FOUNDATION.md",
  "STARK-PRIVATE-TRANSFER-SPEC.md",
  "CRYPTOGRAPHER-REVIEW-PACKET-299.md",
  "PQSB-SIGNET-REHEARSAL-65.md",
  "QSB-ADOPTION.md",
  "PEG-DESIGN.md",
  "SIGNET-MUSD-DEMO.md",
]) {
  assert.ok(js.includes(doc) || html.includes(doc), `Missing featured doc reference ${doc}`);
}
assert.ok(html.includes("VERIFY-MILESTONES.md"), "Missing VERIFY-MILESTONES.md link in index.html");
assert.ok(html.includes("SIGNET-MUSD-DEMO.md"), "Missing SIGNET-MUSD-DEMO.md link in index.html");

// 5. Faucet lives under the signet host (moved from faucet.mastercoin.org)
assert.ok(
  html.includes("https://signet.mastercoin.org/faucet"),
  "Faucet links must use https://signet.mastercoin.org/faucet"
);
assert.doesNotMatch(html, /faucet\.mastercoin\.org/, "Old faucet host must not be linked");

console.log("mastercoin-signet smoke test: PASS");
