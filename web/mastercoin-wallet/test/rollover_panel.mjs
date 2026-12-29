import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(__dirname, "..");

const html = fs.readFileSync(path.join(webDir, "index.html"), "utf8");
const js = fs.readFileSync(path.join(webDir, "rollover.js"), "utf8");
const appJs = fs.readFileSync(path.join(webDir, "app.js"), "utf8");
const sw = fs.readFileSync(path.join(webDir, "sw.js"), "utf8");
const buildSh = fs.readFileSync(path.join(webDir, "build.sh"), "utf8");

assert.ok(html.includes('id="view-dev"'), "index.html must keep the developer tools view");
assert.ok(html.includes("Rollover planner (unsigned PSBTs)"));
assert.ok(html.includes("only plans and builds unsigned PSBTs"));
assert.ok(html.includes("MSC balance in base units, 100000000 = 1 MSC"));
assert.ok(html.includes("Other property balance in base units"));
assert.ok(html.includes("Previous transaction hex"));
assert.ok(js.includes("prev_tx_hex"));
assert.ok(js.includes("ecosystem"));
assert.ok(!html.includes('id="view-rollover"'), "rollover must not be its own screen");
assert.ok(!html.includes('id="btn-rollover"'), "Settings must not promise a fund-moving rollover flow");
assert.ok(!html.includes('id="btn-lock-rollover"'));
assert.ok(!html.includes("roll-shield-dest"), "UI must not offer an unused msc1 shield field");
assert.ok(html.includes('src="./rollover.js"'));
assert.ok(!/<script(?![^>]*src=)/i.test(html), "index.html must not contain inline scripts");

for (const forbidden of ["innerHTML", "outerHTML", "document.write", "eval(", "new Function", "localStorage", "sessionStorage", "indexedDB", "readShownVault", "idbAddNew", "idbReplaceIfMatch", "idbDeleteIfMatch"]) {
  assert.ok(!js.includes(forbidden), `rollover.js must not use '${forbidden}'`);
}
assert.ok(js.includes("wasm_assess_address_exposure"));
assert.ok(js.includes("wasm_build_rollover_plan"));
assert.ok(js.includes("send_all_then_btc"));
assert.ok(js.includes("clearRolloverState"));
assert.ok(js.includes("clearPlanOutput"));
assert.ok(js.includes("mastercoin-wallet-locked"));
assert.ok(!js.includes("roll-shield-dest"));
assert.ok(js.includes("encoded.fill(0)"), "rollover.js must zeroize WASM input buffers");
assert.ok(js.includes("URL.revokeObjectURL"));
assert.ok(appJs.includes("mastercoin-wallet-locked"), "lock must notify the rollover planner");
assert.ok(!appJs.includes("view-rollover"));
assert.ok(!appJs.includes("btn-lock-rollover"));
assert.ok(appJs.includes("readShownVault"));
assert.ok(appJs.includes("isVaultCiphertext"));
assert.ok(appJs.includes("idbAddNew"));
assert.ok(appJs.includes("idbReplaceIfMatch"));
assert.ok(appJs.includes("idbDeleteIfMatch"));

assert.ok(sw.includes("./rollover.js"), "service worker must cache rollover.js");
assert.ok(buildSh.includes("rollover.js"), "build.sh must stage rollover.js");

console.log("PASS: Roll / Upgrade Wallet panel static checks");
