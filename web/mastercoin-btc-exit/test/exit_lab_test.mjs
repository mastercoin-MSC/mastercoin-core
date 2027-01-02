import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  EXIT_SEQUENCE,
  auditVaultScript,
  balanceFinalitySummary,
  buildRehearsalVault,
  formatCliCommand,
  hexToBytes,
  normalizeRehearsalNetwork,
  planRbfBump,
  planUnilateralExit,
  validateDestinationAddress,
} from "../exit_engine.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");

// Exact golden vector printed by Rust `signet_vault_drill_1216::golden_cross_language_vector_for_web_exit_lab`.
const GOLDEN = {
  seedHex: "1111111111111111111111111111111111111111111111111111111111111111",
  index: 0,
  quorum: [
    "03b989bb9cdd4e01742ff6f77a665dd7ebcaaa3cab308bfa3aa54e16ad8bcafad9",
    "030b1a1807f7b1cdb9de158d7154a38fd788da4d47aa4e416d1de45bca4fe44570",
    "03f7f9000e0494505748a114879b9b6d4aa7c120ac3ea23bfcfc9ecfc65069026d",
  ],
  denominationSats: 10_000,
  fundingHeight: 337_812,
  cltvDelayBlocks: 6,
  expectedHolderPk: "027ad0931a096529af9a4f280a1f04e03c7045d65db0d647357907702697ba908a",
  expectedPreimageHash: "aa2202b19fad5594628ed6a887ee49c485312217d7448d1b64c230a1dd1ee171",
  expectedCltvHeight: 337_818,
  expectedWsHex:
    "6321027ad0931a096529af9a4f280a1f04e03c7045d65db0d647357907702697ba908aad522103b989bb9cdd4e01742ff6f77a665dd7ebcaaa3cab308bfa3aa54e16ad8bcafad921030b1a1807f7b1cdb9de158d7154a38fd788da4d47aa4e416d1de45bca4fe445702103f7f9000e0494505748a114879b9b6d4aa7c120ac3ea23bfcfc9ecfc65069026d53ae67039a2705b175a820aa2202b19fad5594628ed6a887ee49c485312217d7448d1b64c230a1dd1ee1718821027ad0931a096529af9a4f280a1f04e03c7045d65db0d647357907702697ba908aac68",
  expectedP2wshAddr: "tb1qcj0y89klgfglqzmauew3tmyxsr2gef7k8kwd5232kv3zctk9ntqqkf7k38",
};

test("bit-exact cross-language parity with Rust signet_vault_drill golden vector", () => {
  const vault = buildRehearsalVault({
    network: "signet",
    seedHex: GOLDEN.seedHex,
    index: GOLDEN.index,
    operatorPubkeysHex: GOLDEN.quorum,
    denominationSats: GOLDEN.denominationSats,
    fundingHeight: GOLDEN.fundingHeight,
    cltvDelayBlocks: GOLDEN.cltvDelayBlocks,
  });
  assert.equal(vault.holderPubkeyHex, GOLDEN.expectedHolderPk);
  assert.equal(vault.exitPreimageHashHex, GOLDEN.expectedPreimageHash);
  assert.equal(vault.cltvHeight, GOLDEN.expectedCltvHeight);
  assert.equal(vault.witnessScriptBytes.length, 219);
  assert.equal(vault.witnessScriptHex, GOLDEN.expectedWsHex);
  assert.equal(vault.p2wshAddress, GOLDEN.expectedP2wshAddr);
  assert.equal(vault.audit.passed, true);
});

test("ruling 5 audit fails closed on mutated or operator-only scripts", () => {
  const ws = hexToBytes(GOLDEN.expectedWsHex);
  assert.equal(auditVaultScript(ws).passed, true);

  // Flip a byte in the OP_ELSE holder pubkey -> must fail Ruling 5.
  const badHolder = ws.slice();
  badHolder[badHolder.length - 5] ^= 0x01;
  assert.equal(auditVaultScript(badHolder).passed, false);

  // Corrupt OP_IF opcode -> must fail immediately.
  const badIf = ws.slice();
  badIf[0] = 0x64;
  assert.equal(auditVaultScript(badIf).passed, false);

  // Append trailing byte -> must fail.
  const trailing = new Uint8Array([...ws, 0x51]);
  assert.equal(auditVaultScript(trailing).passed, false);
});

test("destination address validator accepts arbitrary tb1q/tb1p and rejects mainnet", () => {
  const okP2wpkh = validateDestinationAddress("tb1qdf3mjfsy9z2rjdn3p3szrcfwjg5w2k3ctxjxst", "signet");
  assert.equal(okP2wpkh.valid, true);
  assert.equal(okP2wpkh.kind, "P2WPKH");

  const okP2wsh = validateDestinationAddress(GOLDEN.expectedP2wshAddr, "signet");
  assert.equal(okP2wsh.valid, true);
  assert.equal(okP2wsh.kind, "P2WSH");

  // Official BIP-350 testnet/signet witness-v1 Taproot (Bech32m) address vector.
  const taprootAddr = "tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c";
  const okP2tr = validateDestinationAddress(taprootAddr, "signet");
  assert.equal(okP2tr.valid, true);
  assert.equal(okP2tr.kind, "P2TR (Taproot)");
  assert.equal(okP2tr.hrp, "tb");
  assert.equal(okP2tr.programLen, 32);

  // Unilateral exit planner accepts a real tb1p Taproot destination.
  const taprootExit = planUnilateralExit({
    denominationSats: 10_000,
    feeRateSatPerVb: 1,
    destinationAddress: taprootAddr,
    network: "signet",
    cltvHeight: 337_818,
  });
  assert.equal(taprootExit.destinationAddress, taprootAddr);
  assert.equal(taprootExit.destinationKind, "P2TR (Taproot)");

  // Corrupted Bech32m checksum on tb1p address must fail closed.
  const badTaproot = "tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0d";
  assert.equal(validateDestinationAddress(badTaproot, "signet").valid, false);

  // Mainnet addresses (including bc1p Taproot) strictly refused on Signet.
  assert.equal(validateDestinationAddress("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "signet").valid, false);
  assert.equal(
    validateDestinationAddress("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0", "signet").valid,
    false,
  );
  assert.equal(validateDestinationAddress("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P", "signet").valid, false);
  assert.equal(validateDestinationAddress("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy", "signet").valid, false);
});

test("network allowlist fails closed on mainnet case variants and unknown or empty networks", () => {
  assert.equal(normalizeRehearsalNetwork("signet"), "signet");
  assert.equal(normalizeRehearsalNetwork("Signet"), "signet");
  assert.equal(normalizeRehearsalNetwork("testnet"), "testnet");
  assert.equal(normalizeRehearsalNetwork("regtest"), "regtest");

  const regtestVault = buildRehearsalVault({
    network: "regtest",
    seedHex: GOLDEN.seedHex,
    operatorPubkeysHex: GOLDEN.quorum,
  });
  assert.equal(regtestVault.network, "regtest");
  assert.match(regtestVault.p2wshAddress, /^bcrt1q/);

  const forbiddenMainnets = ["mainnet", "Mainnet", "MAINNET", " main ", "Bitcoin"];
  for (const net of forbiddenMainnets) {
    assert.throws(() => normalizeRehearsalNetwork(net), /Mainnet is strictly forbidden/);
    assert.equal(
      validateDestinationAddress("tb1qdf3mjfsy9z2rjdn3p3szrcfwjg5w2k3ctxjxst", net).valid,
      false,
    );
    assert.throws(
      () =>
        buildRehearsalVault({
          network: net,
          seedHex: GOLDEN.seedHex,
          operatorPubkeysHex: GOLDEN.quorum,
        }),
      /Mainnet is strictly forbidden/,
    );
    assert.throws(
      () =>
        formatCliCommand({
          network: net,
          quorumHexList: GOLDEN.quorum,
          destinationAddress: "tb1qdf3mjfsy9z2rjdn3p3szrcfwjg5w2k3ctxjxst",
          atHeight: 337_818,
          feeRate: 1,
          rbfFeeRate: 4,
        }),
      /Mainnet is strictly forbidden/,
    );
  }

  const forbiddenUnknowns = ["unknown", "", "   ", "devnet", "signet-bad", null, 42];
  for (const net of forbiddenUnknowns) {
    assert.throws(() => normalizeRehearsalNetwork(net), /Unsupported network/);
    assert.equal(
      validateDestinationAddress("tb1qdf3mjfsy9z2rjdn3p3szrcfwjg5w2k3ctxjxst", net).valid,
      false,
    );
    assert.throws(
      () =>
        buildRehearsalVault({
          network: net,
          seedHex: GOLDEN.seedHex,
          operatorPubkeysHex: GOLDEN.quorum,
        }),
      /Unsupported network/,
    );
    assert.throws(
      () =>
        planUnilateralExit({
          denominationSats: 10_000,
          feeRateSatPerVb: 1,
          destinationAddress: "tb1qdf3mjfsy9z2rjdn3p3szrcfwjg5w2k3ctxjxst",
          network: net,
          cltvHeight: 337_818,
        }),
      /Unsupported network/,
    );
  }
});

test("unilateral exit, BIP-125 RBF bump, and payout floor enforcement", () => {
  const dest = "tb1qdf3mjfsy9z2rjdn3p3szrcfwjg5w2k3ctxjxst";
  assert.equal(EXIT_SEQUENCE, 0xfffffffd);
  const bump = planRbfBump({
    denominationSats: 10_000,
    previousFeeRate: 1,
    newFeeRate: 4,
    destinationAddress: dest,
    network: "signet",
    cltvHeight: 337_818,
  });
  assert.equal(bump.previous.payoutSats, 8_733);
  assert.equal(bump.previous.feeSats, 267);
  assert.equal(bump.replacement.payoutSats, 7_932);
  assert.equal(bump.replacement.feeSats, 1_068);
  assert.equal(bump.feeDeltaSats, 801);
  assert.equal(bump.previous.bip125Rbf, true);
  assert.equal(bump.previous.bip65CltvEnabled, true);

  // Non-increasing RBF fee rate refused.
  assert.throws(
    () =>
      planRbfBump({
        denominationSats: 10_000,
        previousFeeRate: 4,
        newFeeRate: 4,
        destinationAddress: dest,
        network: "signet",
        cltvHeight: 337_818,
      }),
    /strictly exceed/,
  );

  // Fee eating below MIN_PAYOUT_SATS (5,460) refused.
  assert.throws(
    () =>
      planUnilateralExit({
        denominationSats: 10_000,
        feeRateSatPerVb: 20,
        destinationAddress: dest,
        network: "signet",
        cltvHeight: 337_818,
      }),
    /MIN_PAYOUT_SATS/,
  );
});

test("honest 2-state balance finality summary distinguishes pending rotation vs vault-backed", () => {
  const pending = balanceFinalitySummary("pending_rotation");
  assert.equal(pending.exitWithoutOperators, false);
  assert.match(pending.c4Exposure, /C4/);

  const backed = balanceFinalitySummary("vault_backed");
  assert.equal(backed.exitWithoutOperators, true);
  assert.match(backed.badge, /Sovereign Exit Ready/);
});

test("strict CSP, zero external CDNs, Sapphire Teal tokens, and safe DOM rendering", () => {
  const html = fs.readFileSync(path.join(root, "index.html"), "utf8");
  const css = fs.readFileSync(path.join(root, "styles.css"), "utf8");
  const js = fs.readFileSync(path.join(root, "app.js"), "utf8");

  assert.match(html, /Content-Security-Policy/);
  assert.match(html, /default-src 'self'; script-src 'self'; style-src 'self'/);
  assert.doesNotMatch(html, /fonts\.googleapis|unpkg\.com|jsdelivr\.net|cdnjs|unsafe-inline/);
  assert.doesNotMatch(html, /\bstyle\s*=/i);
  assert.doesNotMatch(js, /\bstyle\s*=/i);
  assert.doesNotMatch(js, /\.(?:innerHTML|outerHTML)\b|insertAdjacentHTML\b/);
  assert.match(js, /document\.createElement/);
  assert.match(js, /\.textContent\s*=/);
  assert.match(css, /--brand:\s*#063b52/i);
  assert.match(css, /--brand-2:\s*#0066ac/i);
  assert.match(css, /\[data-theme="dark"\]/);
  assert.match(css, /\.finality-head\b/);
  assert.match(css, /\.finality-meta\b/);
  assert.match(css, /\.finality-summary\b/);
  assert.match(css, /\.finality-c4\b/);
  assert.match(js, /function parseStrictUint/);
  assert.doesNotMatch(js, /\bparseInt\s*\(/);
});

test("formatCliCommand rejects shell injection and malformed inputs", () => {
  assert.throws(
    () =>
      formatCliCommand({
        network: "signet",
        quorumHexList: GOLDEN.quorum,
        destinationAddress: "tb1qdf3mjfsy9z2rjdn3p3szrcfwjg5w2k3ctxjxst; rm -rf /",
        atHeight: 337_818,
        feeRate: 1,
        rbfFeeRate: 4,
      }),
    /Invalid destinationAddress/,
  );
  assert.throws(
    () =>
      formatCliCommand({
        network: "signet",
        quorumHexList: ["bad", GOLDEN.quorum[1], GOLDEN.quorum[2]],
        destinationAddress: "tb1qdf3mjfsy9z2rjdn3p3szrcfwjg5w2k3ctxjxst",
        atHeight: 337_818,
        feeRate: 1,
        rbfFeeRate: 4,
      }),
    /66-hex/,
  );
  assert.throws(
    () =>
      formatCliCommand({
        network: "signet",
        quorumHexList: GOLDEN.quorum,
        destinationAddress: "tb1qdf3mjfsy9z2rjdn3p3szrcfwjg5w2k3ctxjxst",
        atHeight: 337_818,
        feeRate: 0,
        rbfFeeRate: 4,
      }),
    /positive safe integer/,
  );
  const cmd = formatCliCommand({
    network: "signet",
    quorumHexList: GOLDEN.quorum,
    destinationAddress: "tb1qdf3mjfsy9z2rjdn3p3szrcfwjg5w2k3ctxjxst",
    atHeight: 337_818,
    feeRate: 1,
    rbfFeeRate: 4,
  });
  assert.match(cmd, /--payout-address tb1qdf3mjfsy9z2rjdn3p3szrcfwjg5w2k3ctxjxst/);
  assert.match(cmd, /--rbf-fee-rate 4/);
});
