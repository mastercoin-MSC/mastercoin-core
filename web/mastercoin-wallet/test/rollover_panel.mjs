import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(__dirname, "..");

const html = fs.readFileSync(path.join(webDir, "index.html"), "utf8");
const js = fs.readFileSync(path.join(webDir, "rollover.js"), "utf8");
const sw = fs.readFileSync(path.join(webDir, "sw.js"), "utf8");
const buildSh = fs.readFileSync(path.join(webDir, "build.sh"), "utf8");

assert.ok(html.includes('id="view-rollover"'), "index.html must include the Roll / Upgrade panel");
assert.ok(html.includes("Roll / Upgrade Old Wallet"));
assert.ok(html.includes('src="./rollover.js"'));
assert.ok(!/<script(?![^>]*src=)/i.test(html), "index.html must not contain inline scripts");

for (const forbidden of ["innerHTML", "outerHTML", "document.write", "eval(", "new Function", "localStorage", "sessionStorage"]) {
  assert.ok(!js.includes(forbidden), `rollover.js must not use '${forbidden}'`);
}
assert.ok(js.includes("wasm_assess_address_exposure"));
assert.ok(js.includes("wasm_build_rollover_plan"));
assert.ok(js.includes("send_all_then_btc"));
assert.ok(!js.includes('id="roll-wif"') && !js.includes("roll-seed"), "rollover.js must not collect WIFs or seeds");
assert.ok(html.includes("never asks for a WIF, seed, or private key"));
assert.ok(js.includes("encoded.fill(0)"), "rollover.js must zeroize WASM input buffers");
assert.ok(js.includes("URL.revokeObjectURL"));

assert.ok(sw.includes("./rollover.js"), "service worker must cache rollover.js");
assert.ok(buildSh.includes("rollover.js"), "build.sh must stage rollover.js");

console.log("PASS: Roll / Upgrade Wallet panel static checks");
