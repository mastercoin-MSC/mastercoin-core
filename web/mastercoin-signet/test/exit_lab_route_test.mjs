import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SIGNET_ROOT = path.resolve(__dirname, "..");
const EXIT_LAB_DIR = path.join(SIGNET_ROOT, "public", "exit-lab");
const SOURCE_DIR = path.resolve(SIGNET_ROOT, "..", "mastercoin-btc-exit");

test("exit-lab assets exist and match web/mastercoin-btc-exit byte-for-byte", () => {
  for (const name of ["index.html", "styles.css", "app.js", "exit_engine.mjs"]) {
    assert.ok(fs.existsSync(path.join(EXIT_LAB_DIR, name)), `missing exit-lab/${name}`);
  }
  for (const name of ["styles.css", "app.js", "exit_engine.mjs"]) {
    const a = fs.readFileSync(path.join(EXIT_LAB_DIR, name));
    const b = fs.readFileSync(path.join(SOURCE_DIR, name));
    assert.equal(Buffer.compare(a, b), 0, `parity drift in exit-lab/${name}`);
  }
});

test("exit-lab HTML and JS uphold strict CSP (zero inline style= or innerHTML)", () => {
  const html = fs.readFileSync(path.join(EXIT_LAB_DIR, "index.html"), "utf8");
  const js = fs.readFileSync(path.join(EXIT_LAB_DIR, "app.js"), "utf8");
  assert.ok(html.includes("default-src 'self'"), "CSP default-src missing");
  assert.ok(html.includes("script-src 'self'"), "CSP script-src missing");
  assert.ok(html.includes("style-src 'self'"), "CSP style-src missing");
  assert.ok(!/\bstyle\s*=/i.test(html), "inline style= forbidden under strict CSP");
  assert.ok(!/\binnerHTML\b/.test(js), "innerHTML forbidden in exit-lab/app.js");
  assert.ok(html.includes('href="/"'), "missing back-link to Signet Verifier");
});

test("signet landing page links to /exit-lab/ in desktop nav, mobile drawer, and featured header", () => {
  const indexHtml = fs.readFileSync(path.join(SIGNET_ROOT, "public", "index.html"), "utf8");
  const matches = indexHtml.match(/href="\/exit-lab\/"/g) || [];
  assert.ok(matches.length >= 3, `expected >= 3 /exit-lab/ links, got ${matches.length}`);
});

test("exit-lab engine reproduces canonical #1221/#1222 Signet P2WSH golden vector", async () => {
  const { buildRehearsalVault } = await import(
    new URL("../public/exit-lab/exit_engine.mjs", import.meta.url)
  );
  const v = buildRehearsalVault({
    network: "signet",
    seedHex: "11".repeat(32),
    index: 0,
    operatorPubkeysHex: [
      "03b989bb9cdd4e01742ff6f77a665dd7ebcaaa3cab308bfa3aa54e16ad8bcafad9",
      "030b1a1807f7b1cdb9de158d7154a38fd788da4d47aa4e416d1de45bca4fe44570",
      "03f7f9000e0494505748a114879b9b6d4aa7c120ac3ea23bfcfc9ecfc65069026d",
    ],
    denominationSats: 10_000,
    fundingHeight: 337_812,
    cltvDelayBlocks: 6,
  });
  assert.equal(v.witnessScriptBytes.length, 219);
  assert.equal(
    v.p2wshAddress,
    "tb1qcj0y89klgfglqzmauew3tmyxsr2gef7k8kwd5232kv3zctk9ntqqkf7k38",
  );
  assert.equal(v.cltvHeight, 337_818);
  assert.equal(v.audit.passed, true);
});
