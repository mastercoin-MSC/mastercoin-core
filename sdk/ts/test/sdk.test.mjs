import assert from "node:assert/strict";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { MastercoinSdk, MastercoinSdkError } from "../index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const wasmPath = path.resolve(
  __dirname,
  "../../../rust/target/wasm32-unknown-unknown/release/mastercoin_wasm.wasm"
);

test("@mastercoin/sdk live WASM integration: wallet lifecycle, subaddress, URI, and guards", async () => {
  const sdk = await MastercoinSdk.fromFile(wasmPath);

  const ver = sdk.version();
  assert.equal(ver.abi_version, 1);
  assert.equal(ver.target, "wasm32");

  // Create wallet -> derive PQ subaddress -> classify
  const created = sdk.createWallet({ passphrase: "sdk-test-passphrase", kdfRounds: 1000 });
  assert.ok(created.address.startsWith("msc1"));
  assert.equal(created.mnemonic.split(" ").length, 24);
  assert.ok(created.mcw_base64.startsWith("TUNXMQ"));

  const sub = sdk.deriveSubaddress(created.handle, 0, 1);
  assert.ok(sub.address.startsWith("msc1"));
  assert.notEqual(sub.address, created.address);

  const cls = sdk.validateAddress(sub.address);
  assert.equal(cls.valid, true);
  assert.equal(cls.kind, "shielded_subaddress_v2");
  assert.equal(cls.quantum_safe, true);

  // Build Universal Payment URI with multi-chain rails
  const uri = sdk.buildPaymentUri({
    recipient: created.address,
    assetId: 31,
    amountAtomic: 2500000000,
    rails: ["btc", "xmr", "arb-usdt", "sol"],
    label: "Acme Shop",
  });
  assert.ok(uri.uri.startsWith("mastercoin:msc1"));
  assert.ok(uri.uri.includes("asset=31"));

  // Send Studio quantum-safe guard blocks public_l1 when requireQuantumSafe=true
  const est = sdk.estimateSend({
    rail: "public_l1",
    feeRateSatVb: 10,
    requireQuantumSafe: true,
    sourceIsShielded: true,
  });
  assert.equal(est.blocked_by_quantum_guard, true);
  assert.equal(est.privacy_downgrade_warning, true);

  // Lock & unlock MCW1 + restore 24-word BIP-39
  assert.equal(sdk.lockWallet(created.handle).locked, true);

  const unlocked = sdk.unlockMcw({
    mcwBase64: created.mcw_base64,
    passphrase: "sdk-test-passphrase",
  });
  assert.equal(unlocked.address, created.address);
  sdk.lockWallet(unlocked.handle);

  assert.throws(
    () => sdk.unlockMcw({ mcwBase64: created.mcw_base64, passphrase: "wrong-password" }),
    MastercoinSdkError
  );

  const restored = sdk.restoreWallet({
    mnemonic: created.mnemonic,
    passphrase: "fresh-sdk-passphrase",
    kdfRounds: 1000,
  });
  assert.equal(restored.address, created.address);
  sdk.lockWallet(restored.handle);
});
