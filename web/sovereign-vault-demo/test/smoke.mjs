import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

if (!globalThis.crypto) {
  globalThis.crypto = webcrypto;
}

const here = dirname(fileURLToPath(import.meta.url));
const vaultSrc = readFileSync(join(here, "..", "vault.js"), "utf8");
const ctx = {
  globalThis,
  crypto: globalThis.crypto,
  TextEncoder,
  TextDecoder,
  Uint8Array,
  Array,
  JSON,
  Math,
  Number,
  String,
  BigInt,
  Error,
  console,
};
vm.createContext(ctx);
vm.runInContext(vaultSrc, ctx);
const V = ctx.globalThis.SovereignVault;
assert.ok(V, "SovereignVault failed to load");

assert.equal(
  V.sha256Hex(""),
  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
);

const record = await V.createLocalRecord({
  kind: "insurance_policy",
  passphrase: "demo-passphrase",
});
assert.equal(record.leaves.length, 4);
assert.ok(record.encrypted.ciphertext_hex.length > 32);
assert.equal(record.encrypted.alg, "AES-256-GCM");

const anchor = V.sealAnchor(record, 1);
assert.equal(anchor.domain, "mastercoin-sovereign-vault/v1");
assert.equal(anchor.anchor_hex.length, 130);
assert.equal(anchor.op_return_hex.length, 150);
assert.equal(anchor.op_return_hex.slice(0, 4), "6a49");
assert.equal(anchor.property_vault.legal_hold, false);

const proof = V.exportSelectiveProof(record, "policy_active");
assert.equal(proof.disclosed.name, "policy_active");
assert.equal(proof.disclosed.value, "true");
assert.equal(proof.path.length, 2);
const exported = JSON.stringify(proof);
assert.equal(exported.includes("demo-policy-551"), false);
assert.equal(exported.includes("gold"), false);

const pass = V.verifyProofBundle(JSON.parse(exported));
assert.equal(pass.state, "PASS");
assert.equal(pass.valid, true);
assert.equal(pass.root_hex, anchor.merkle_root_hex);

const tampered = JSON.parse(exported);
tampered.disclosed.value = "false";
const bad = V.verifyProofBundle(tampered);
assert.equal(bad.state, "TAMPERED");
assert.equal(bad.valid, false);

const truncated = JSON.parse(exported);
truncated.path = truncated.path.slice(0, -1);
assert.equal(V.verifyProofBundle(truncated).state, "TAMPERED");

const wrongDomain = JSON.parse(exported);
wrongDomain.domain = "mastercoin-record-contract/v1";
assert.equal(V.verifyProofBundle(wrongDomain).state, "TAMPERED");

record.legalHold = true;
record.holdId = "HOLD-DEMO-001";
record.vaultStatus = "legal_hold";
V.sealAnchor(record, 1);
const held = V.exportSelectiveProof(record, "policy_active");
const holdResult = V.verifyProofBundle(held);
assert.equal(holdResult.state, "LEGAL-HOLD");
assert.equal(holdResult.valid, true);

const vectors = JSON.parse(
  readFileSync(join(here, "canonical_vectors.json"), "utf8")
);
const sharedPass = V.verifyProofBundle(vectors.valid.bundle);
assert.equal(sharedPass.state, "PASS");
assert.equal(sharedPass.valid, true);
for (const negative of vectors.negatives) {
  const result = V.verifyProofBundle(negative.bundle);
  assert.equal(result.valid, false, negative.id);
  assert.equal(result.state, "TAMPERED", negative.id);
}
assert.ok(
  vectors.negatives.some((n) => n.id === "utf8_oversized_name"),
  "missing utf8_oversized_name regression"
);
assert.ok(
  vectors.negatives.some((n) => n.id === "utf8_oversized_value"),
  "missing utf8_oversized_value regression"
);
assert.ok(
  vectors.negatives.some((n) => n.id === "legal_hold_string_false"),
  "missing legal_hold_string_false regression"
);

console.log("sovereign-vault-demo smoke: PASS");
console.log("  create -> anchor -> selective-proof -> verify: PASS");
console.log("  tamper / truncated / wrong-domain: TAMPERED");
console.log("  legal-hold fence: LEGAL-HOLD");
console.log("  shared canonical negatives: " + vectors.negatives.length + " rejected");
