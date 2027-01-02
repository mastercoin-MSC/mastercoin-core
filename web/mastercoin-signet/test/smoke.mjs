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

// 5. Red-team UI regression checks (badge spoofing, float53 precision, sync guard)
assert.match(js, /parseDecimalWillets/, "Simulator must parse decimal strings directly to BigInt without float53 * 1e8");
assert.doesNotMatch(js, /Math\.round\(clamped \* 1e8\)/, "Float53 * 1e8 precision loss must not remain in app.js");
assert.match(js, /Spoofed MCPR1 \(Sender != Property Issuer\)/, "MCPR1 card must flag non-issuer sender spoofing");
assert.match(js, /Undercollateralized vs Actual L1 Supply/, "MCPR1 card must flag under-reported L1 supply");
assert.match(js, /Expired MCPR1 Anchor/, "MCPR1 card must flag expired MCPR1 anchors");
assert.match(js, /Rejected: Mint Delta Must Be > 0/, "Simulator must explain delta <= 0 rejection");

// Verify MCPT verdict regex never classifies 'invalid/refused' as green badge-ok!
const classifyMcpt = (verdict) =>
  /\b(?:invalid|refused|non-canonical)\b/i.test(verdict)
    ? "badge-err"
    : /\bapplied\b|^valid:/i.test(verdict)
      ? "badge-ok"
      : "badge-warn";
assert.equal(classifyMcpt("invalid/refused by Mastercoin Core #767 consensus"), "badge-err");
assert.equal(classifyMcpt("CANONICAL (UNVERIFIED)"), "badge-warn");
assert.equal(classifyMcpt("valid: applied by Mastercoin Core #767 consensus"), "badge-ok");

// 6. Disclosed EVM USDC/USDT Proxy Dollar verifier & mandatory risk disclosure checks
for (const id of [
  "proxy-por-verifier",
  "evm-chain-id",
  "evm-asset",
  "evm-vault-addr",
  "evm-check-out",
  "por-inspect-form",
  "por-rep-input",
  "por-inspect-out",
]) {
  assert.ok(html.includes(`id="${id}"`), `Missing #${id} in index.html`);
}
assert.match(js, /renderRiskDisclosureBanner/, "Missing renderRiskDisclosureBanner helper in app.js");
assert.match(js, /initProxyPorVerifier/, "Missing initProxyPorVerifier in app.js");
assert.match(js, /\/evm-reserve\//, "Missing /evm-reserve/ endpoint in app.js");
assert.match(js, /\/por\/inspect/, "Missing /por/inspect endpoint in app.js");
assert.match(js, /Undercollateralized EVM Reserve Vault/, "Missing undercollateralized EVM vault badge in app.js");

// 7. Multi-currency (OP, EURC, PAXG, XAUt), Circle xReserve, Self-Serve Launch Kit & strict CSP checks
for (const id of [
  "peg-launch-details",
  "peg-launch-form",
  "launch-network",
  "launch-model",
  "launch-chain",
  "launch-vault-kind",
  "launch-vault-addr",
  "launch-prop-id",
  "launch-label",
  "peg-launch-out",
]) {
  assert.ok(html.includes(`id="${id}"`), `Missing #${id} in index.html`);
}
assert.match(html, /value="10">Optimism/, "Missing Optimism (10) chain option");
assert.match(html, /value="eurc"/, "Missing EURC asset option");
assert.match(html, /value="paxg"/, "Missing PAXG asset option");
assert.match(html, /value="xaut"/, "Missing XAUt asset option");
assert.match(html, /circle_xreserve/, "Missing circle_xreserve vault kind option");
assert.match(js, /initPegLaunchGenerator/, "Missing initPegLaunchGenerator in app.js");
assert.doesNotMatch(html, /\bstyle=/i, "Strict CSP: index.html must have zero inline style= attributes");
assert.doesNotMatch(js, /\bstyle="/i, "Strict CSP: app.js must have zero inline style= attributes");

// 8. Live L1 DEx & MetaDEx orderbook UI + build-dex-* CLI recipe checks
for (const id of [
  "dex-orderbook-section",
  "dex-filter-form",
  "dex-prop-filter",
  "dex-pair-filter",
  "dex-refresh-btn",
  "dex-orderbook-out",
]) {
  assert.ok(html.includes(`id="${id}"`), `Missing #${id} in index.html`);
}
assert.match(js, /initDexOrderbook/, "Missing initDexOrderbook in app.js");
assert.match(js, /\/dex/, "Missing /dex endpoint in app.js");
assert.match(js, /\/orderbook\//, "Missing /orderbook/ endpoint in app.js");
assert.match(js, /build-dex-sell/, "Missing build-dex-sell CLI recipe in app.js");
assert.match(js, /build-dex-accept/, "Missing build-dex-accept CLI recipe in app.js");
assert.match(js, /build-dex-pay/, "Missing build-dex-pay CLI recipe in app.js");
assert.match(js, /--expected-seller/, "Missing --expected-seller safety guard in buyer CLI");
assert.ok(html.includes("PEGGED-CURRENCIES-GUIDE.md"), "Missing PEGGED-CURRENCIES-GUIDE.md link in index.html");

console.log("mastercoin-signet smoke test: PASS");
