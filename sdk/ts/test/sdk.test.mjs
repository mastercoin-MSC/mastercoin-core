import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { MastercoinSdk, MastercoinSdkError, parseU64Decimal } from "../index.mjs";
import {
  MastercoinPayElement,
  assertMastercoinPaymentUri,
  clearWidgetSdkCache,
  parseWidgetAttributes,
  resolveTrustedWasmUrl,
} from "../pay-widget.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function resolveWasmPath() {
  if (process.env.MASTERCOIN_WASM_PATH) {
    return path.resolve(process.env.MASTERCOIN_WASM_PATH);
  }
  const targetDir = process.env.CARGO_TARGET_DIR
    ? path.resolve(process.env.CARGO_TARGET_DIR)
    : path.resolve(__dirname, "../../../rust/target");
  return path.join(targetDir, "wasm32-unknown-unknown/release/mastercoin_wasm.wasm");
}

function makeMockWasmInstance({ unterminated = false, onBuildUri, onValidate } = {}) {
  const memory = new WebAssembly.Memory({ initial: 1 });
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();
  let heap = 1024;
  const freedPtrs = [];

  function allocCString(str) {
    const bytes = encoder.encode(str);
    const ptr = heap;
    heap += bytes.length + 16;
    const mem = new Uint8Array(memory.buffer);
    mem.set(bytes, ptr);
    mem[ptr + bytes.length] = 0;
    return ptr;
  }

  function readCString(ptr) {
    const mem = new Uint8Array(memory.buffer);
    let end = ptr;
    while (end < mem.length && mem[end] !== 0) end++;
    return decoder.decode(mem.subarray(ptr, end));
  }

  const noop = () => allocCString('{"ok":true}');
  return {
    freedPtrs,
    instance: {
      exports: {
        memory,
        wasm_alloc: (len) => {
          const ptr = heap;
          heap += len + 16;
          return ptr;
        },
        wasm_free: (ptr) => {
          freedPtrs.push(ptr);
        },
        wasm_free_string: (ptr) => {
          freedPtrs.push(ptr);
        },
        wasm_version: () => {
          if (unterminated) {
            const mem = new Uint8Array(memory.buffer);
            mem.fill(0x41, memory.buffer.byteLength - 8);
            return memory.buffer.byteLength - 8;
          }
          return allocCString('{"ok":true,"abi_version":1,"crate_version":"0.1.0","target":"wasm32","capabilities":[]}');
        },
        wasm_wallet_create: noop,
        wasm_wallet_unlock_mcw: noop,
        wasm_wallet_restore: noop,
        wasm_wallet_lock: noop,
        wasm_wallet_subaddress: noop,
        wasm_validate_address: (ptr) => {
          const raw = readCString(ptr);
          const out = onValidate
            ? onValidate(raw)
            : { ok: true, valid: raw.startsWith("msc1"), kind: "shielded_msc1_v1", label: "Shielded" };
          return allocCString(JSON.stringify(out));
        },
        wasm_build_payment_uri: (ptr) => {
          const rawJson = readCString(ptr);
          const out = onBuildUri
            ? onBuildUri(rawJson)
            : { ok: true, uri: `mastercoin:${JSON.parse(rawJson).recipient}` };
          return allocCString(JSON.stringify(out));
        },
        wasm_estimate_send: noop,
      },
    },
  };
}

function makeFakeDom() {
  class FakeElement {
    constructor(tag) {
      this.tagName = tag.toUpperCase();
      this.className = "";
      this.textContent = "";
      this.href = "";
      this.type = "";
      this.children = [];
      this.listeners = new Map();
    }
    appendChild(child) {
      this.children.push(child);
      return child;
    }
    replaceChildren(...nodes) {
      this.children = [...nodes];
    }
    get firstChild() {
      return this.children[0] || null;
    }
    removeChild(child) {
      const idx = this.children.indexOf(child);
      if (idx >= 0) this.children.splice(idx, 1);
    }
    addEventListener(type, fn) {
      this.listeners.set(type, fn);
    }
    findAllByClass(cls) {
      const res = [];
      const walk = (n) => {
        if (n.className === cls) res.push(n);
        for (const c of n.children || []) walk(c);
      };
      walk(this);
      return res;
    }
    findFirstByTag(tag) {
      const target = tag.toUpperCase();
      let found = null;
      const walk = (n) => {
        if (found) return;
        if (n.tagName === target) {
          found = n;
          return;
        }
        for (const c of n.children || []) walk(c);
      };
      walk(this);
      return found;
    }
  }
  return {
    createElement: (tag) => new FakeElement(tag),
    makeRoot: () => new FakeElement("shadow-root"),
  };
}

test("@mastercoin/sdk validates WASM ABI exports at construction time", () => {
  assert.throws(() => new MastercoinSdk({}), MastercoinSdkError);
  assert.throws(() => new MastercoinSdk({ exports: { memory: new WebAssembly.Memory({ initial: 1 }) } }), MastercoinSdkError);
});

test("@mastercoin/sdk bounds C-string scan and throws on unterminated WASM memory (no infinite loop)", () => {
  const { instance, freedPtrs } = makeMockWasmInstance({ unterminated: true });
  const sdk = new MastercoinSdk(instance);
  assert.throws(() => sdk.version(), /unterminated C string/);
  assert.equal(freedPtrs.length, 1);
});

test("@mastercoin/sdk rejects embedded NUL bytes and invalid numeric parameters (no silent drops)", () => {
  let lastBuildJson = "";
  const { instance } = makeMockWasmInstance({
    onBuildUri: (rawJson) => {
      lastBuildJson = rawJson;
      return { ok: true, uri: "mastercoin:msc1demo" };
    },
  });
  const sdk = new MastercoinSdk(instance);

  // Embedded NUL byte must be rejected before crossing CStr FFI boundary
  assert.throws(() => sdk.validateAddress("msc1valid\0garbage"), /NUL/);
  assert.throws(() => sdk.buildPaymentUri({ recipient: "msc1valid\0evil" }), /NUL/);

  // Negative, fractional, NaN, and oversized values must throw instead of silently disappearing
  assert.throws(() => sdk.buildPaymentUri({ recipient: "msc1demo", assetId: -1 }), MastercoinSdkError);
  assert.throws(() => sdk.buildPaymentUri({ recipient: "msc1demo", assetId: 1.5 }), MastercoinSdkError);
  assert.throws(() => sdk.buildPaymentUri({ recipient: "msc1demo", assetId: 0x1_0000_0000 }), MastercoinSdkError);
  assert.throws(() => sdk.buildPaymentUri({ recipient: "msc1demo", amountAtomic: -5 }), MastercoinSdkError);
  assert.throws(() => sdk.buildPaymentUri({ recipient: "msc1demo", amountAtomic: 1.25 }), MastercoinSdkError);
  assert.throws(() => sdk.buildPaymentUri({ recipient: "msc1demo", amountAtomic: Number.NaN }), MastercoinSdkError);
  assert.throws(() => sdk.buildPaymentUri({ recipient: "msc1demo", amountAtomic: 2 ** 53 }), MastercoinSdkError);
  assert.throws(() => parseU64Decimal(18446744073709551616n, "amountAtomic"), MastercoinSdkError);

  // Exact u64 precision preserved via BigInt and canonical decimal string
  sdk.buildPaymentUri({
    recipient: "msc1demo",
    assetId: 31,
    amountAtomic: 9223372036854775807n,
    expiresAtUnix: "18446744073709551615",
  });
  assert.ok(lastBuildJson.includes('"amount_atomic":9223372036854775807'), lastBuildJson);
  assert.ok(lastBuildJson.includes('"expires_at_unix":18446744073709551615'), lastBuildJson);
});

test("<mastercoin-pay> URL trust policy, URI scheme guard, and strict numeric attribute parsing", () => {
  // Trusted relative / same-origin URLs allowed
  assert.equal(
    resolveTrustedWasmUrl("./mastercoin_wasm.wasm", { baseHref: "https://shop.example/checkout" }),
    "https://shop.example/mastercoin_wasm.wasm"
  );
  // Untrusted schemes and cross-origin URLs blocked by default
  assert.throws(
    () => resolveTrustedWasmUrl("javascript:alert(1)", { baseHref: "https://shop.example/" }),
    /scheme/
  );
  assert.throws(
    () => resolveTrustedWasmUrl("data:application/wasm;base64,AA==", { baseHref: "https://shop.example/" }),
    /scheme/
  );
  assert.throws(
    () => resolveTrustedWasmUrl("https://evil.example/evil.wasm", { baseHref: "https://shop.example/" }),
    /cross-origin/
  );
  // Explicit opt-in allows cross-origin https: only (still blocks http:)
  assert.equal(
    resolveTrustedWasmUrl("https://cdn.example/mastercoin_wasm.wasm", {
      baseHref: "https://shop.example/",
      allowCrossOrigin: true,
    }),
    "https://cdn.example/mastercoin_wasm.wasm"
  );
  assert.throws(
    () =>
      resolveTrustedWasmUrl("http://cdn.example/mastercoin_wasm.wasm", {
        baseHref: "https://shop.example/",
        allowCrossOrigin: true,
      }),
    /https:/
  );

  // Payment URI scheme guard blocks javascript: / data: / control chars
  assert.equal(assertMastercoinPaymentUri("mastercoin:msc1abc?asset=31"), "mastercoin:msc1abc?asset=31");
  assert.throws(() => assertMastercoinPaymentUri("javascript:alert(1)"), /unsafe payment URI/);
  assert.throws(() => assertMastercoinPaymentUri("mastercoin:msc1abc\nfoo"), /unsafe payment URI/);

  // Strict attribute parsing rejects malformed/negative/zero amounts instead of silently dropping
  assert.throws(() => parseWidgetAttributes({ recipient: "msc1abc", amount: "abc" }), MastercoinSdkError);
  assert.throws(() => parseWidgetAttributes({ recipient: "msc1abc", amount: "-100" }), MastercoinSdkError);
  assert.throws(() => parseWidgetAttributes({ recipient: "msc1abc", amount: "1.5" }), MastercoinSdkError);
  assert.throws(() => parseWidgetAttributes({ recipient: "msc1abc", amount: "0" }), /must be > 0/);
  assert.throws(() => parseWidgetAttributes({ recipient: "msc1abc", asset: "0" }), /positive integer/);
  assert.throws(() => parseWidgetAttributes({ recipient: "msc1abc", asset: "abc" }), /positive integer/);

  const ok = parseWidgetAttributes({
    recipient: "msc1abc",
    asset: "31",
    amount: "9223372036854775807",
  });
  assert.equal(ok.assetId, 31);
  assert.equal(ok.amountAtomic, "9223372036854775807");
});

test("<mastercoin-pay> guards async render races, blocks javascript: URI from compromised WASM, and handles clipboard errors", async () => {
  clearWidgetSdkCache();
  const dom = makeFakeDom();

  function makeWidget(attrs, sdkLoader) {
    const el = new MastercoinPayElement();
    el.isConnected = true;
    el.ownerDocument = dom;
    el.shadowRoot = dom.makeRoot();
    el._attrs = { ...attrs };
    el.getAttribute = (k) => (k in el._attrs ? el._attrs[k] : null);
    el._sdkLoader = sdkLoader;
    return el;
  }

  // 1. Render race: first render resolves AFTER second render -> only 1 card with second recipient
  let resolveFirst;
  let callNum = 0;
  const { instance } = makeMockWasmInstance({
    onBuildUri: (rawJson) => ({ ok: true, uri: `mastercoin:${JSON.parse(rawJson).recipient}` }),
  });
  const sdk = new MastercoinSdk(instance);
  const el = makeWidget({ recipient: "msc1old", asset: "1", amount: "100" }, async () => {
    callNum += 1;
    if (callNum === 1) {
      await new Promise((r) => {
        resolveFirst = r;
      });
    }
    return sdk;
  });

  const p1 = el._render();
  el._attrs.recipient = "msc1fresh";
  const p2 = el._render();
  await p2;
  resolveFirst();
  await p1;

  const cards = el.shadowRoot.findAllByClass("mc-card");
  assert.equal(cards.length, 1);
  const uriBoxes = el.shadowRoot.findAllByClass("mc-uri");
  assert.equal(uriBoxes.length, 1);
  assert.equal(uriBoxes[0].textContent, "mastercoin:msc1fresh");

  // 2. Compromised WASM returning javascript: URI is rejected -> error card, no <a> tag
  const { instance: evilInst } = makeMockWasmInstance({
    onBuildUri: () => ({ ok: true, uri: "javascript:alert(1)" }),
  });
  const evilSdk = new MastercoinSdk(evilInst);
  const evilEl = makeWidget({ recipient: "msc1victim", asset: "1", amount: "50" }, async () => evilSdk);
  await evilEl._render();
  assert.equal(evilEl.shadowRoot.findFirstByTag("a"), null);
  const errs = evilEl.shadowRoot.findAllByClass("mc-err");
  assert.equal(errs.length, 1);
  assert.match(errs[0].textContent, /unsafe payment URI/);

  // 3. Clipboard rejection fails gracefully without unhandled rejection
  const copyBtn = el.shadowRoot.findFirstByTag("button");
  assert.ok(copyBtn);
  const origNav = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: {
      clipboard: {
        writeText: async () => {
          throw new Error("Permission denied");
        },
      },
    },
  });
  try {
    await copyBtn.listeners.get("click")();
    assert.equal(copyBtn.textContent, "Copy failed");
  } finally {
    if (origNav) {
      Object.defineProperty(globalThis, "navigator", origNav);
    }
  }
});

test("@mastercoin/sdk live WASM integration: wallet lifecycle, subaddress, URI, and guards", async (t) => {
  const wasmPath = resolveWasmPath();
  if (!fs.existsSync(wasmPath)) {
    t.skip(
      `compiled mastercoin_wasm.wasm not found at ${wasmPath} (build with: cargo build --release --target wasm32-unknown-unknown --manifest-path rust/Cargo.toml -p mastercoin-wasm)`
    );
    return;
  }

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

test("MCPP1 Private Perps L1 checkpoint codec & halt evaluator enforce zero-tollman and bounds", async () => {
  const {
    MCPP1_WIRE_BYTES,
    DEFAULT_PERPS_HALT_BLOCKS,
    decodeMcpp1Checkpoint,
    encodeMcpp1Checkpoint,
    evaluatePerpsHaltStatus,
    DCAN_WIRE_BYTES,
    decodeDcanAnchor,
  } = await import("../index.mjs");

  assert.equal(MCPP1_WIRE_BYTES, 76);
  assert.equal(DEFAULT_PERPS_HALT_BLOCKS, 144n);
  assert.equal(DCAN_WIRE_BYTES, 65);

  const stateRootHex = "ab".repeat(32);
  const raw = encodeMcpp1Checkpoint({
    epoch: 7n,
    stateRootHex,
    markPrice: 95_000_000_000n,
    vaultReservesAtomic: 18446744073709551000n, // > 2^53 proves exact BigInt preservation
    insuranceFundAtomic: 500_000_000n,
    accountCount: 128,
    protocolFeeBps: 0,
  });
  assert.equal(raw.length, 76);

  const decoded = decodeMcpp1Checkpoint(raw);
  assert.equal(decoded.version, 1);
  assert.equal(decoded.epoch, 7n);
  assert.equal(decoded.stateRootHex, stateRootHex);
  assert.equal(decoded.markPrice, 95_000_000_000n);
  assert.equal(decoded.vaultReservesAtomic, 18446744073709551000n);
  assert.equal(decoded.insuranceFundAtomic, 500_000_000n);
  assert.equal(decoded.accountCount, 128);
  assert.equal(decoded.protocolFeeBps, 0);

  // Hex string decode matches byte-for-byte
  const rawHex = Array.from(raw, (b) => b.toString(16).padStart(2, "0")).join("");
  assert.deepEqual(decodeMcpp1Checkpoint(`0x${rawHex}`), decoded);

  // Zero-tollman enforcement: nonzero protocol_fee_bps MUST fail closed
  const badFee = new Uint8Array(raw);
  badFee[75] = 1;
  assert.throws(() => decodeMcpp1Checkpoint(badFee), /Zero-tollman/);
  assert.throws(
    () =>
      encodeMcpp1Checkpoint({
        epoch: 1,
        stateRootHex,
        markPrice: 100,
        vaultReservesAtomic: 100,
        insuranceFundAtomic: 10,
        accountCount: 1,
        protocolFeeBps: 5,
      }),
    /Zero-tollman/
  );

  // Insolvency (insurance > vault) and zero root / epoch / length MUST fail closed
  const badIns = new Uint8Array(raw);
  const v = new DataView(badIns.buffer);
  v.setBigUint64(54, 100n, false);
  v.setBigUint64(62, 200n, false);
  assert.throws(() => decodeMcpp1Checkpoint(badIns), /insuranceFundAtomic/);
  assert.throws(() => decodeMcpp1Checkpoint(raw.subarray(0, 75)), /76 bytes/);

  // Halt evaluator
  const ok = evaluatePerpsHaltStatus({ checkpointBlockHeight: 800_000, tipHeight: 800_143 });
  assert.equal(ok.forceExitArmed, false);
  assert.equal(ok.blocksSinceCheckpoint, 143n);

  const halted = evaluatePerpsHaltStatus({ checkpointBlockHeight: 800_000, tipHeight: 800_144 });
  assert.equal(halted.forceExitArmed, true);
  assert.equal(halted.blocksSinceCheckpoint, 144n);

  const eq = evaluatePerpsHaltStatus({
    checkpointBlockHeight: 800_000,
    tipHeight: 800_001,
    equivocated: true,
  });
  assert.equal(eq.forceExitArmed, true);

  // DCAN v1 65-byte Bitcoin L1 anchor decode & negative cases
  const dcan = new Uint8Array(65);
  dcan.set([0x44, 0x43, 0x41, 0x4e, 0x01], 0); // "DCAN" v1
  const dv = new DataView(dcan.buffer);
  dv.setBigUint64(5, 42n, false);
  dv.setUint32(13, 1250, false);
  dcan.fill(0xcd, 17, 49);
  dcan.fill(0xef, 49, 65);

  const parsedDcan = decodeDcanAnchor(dcan);
  assert.equal(parsedDcan.version, 1);
  assert.equal(parsedDcan.epochSeq, 42n);
  assert.equal(parsedDcan.entryCount, 1250);
  assert.equal(parsedDcan.merkleRootHex, "cd".repeat(32));
  assert.equal(parsedDcan.profileDigestHex, "ef".repeat(16));

  const badCount = new Uint8Array(dcan);
  new DataView(badCount.buffer).setUint32(13, 50_001, false);
  assert.throws(() => decodeDcanAnchor(badCount), /entryCount/);
  assert.throws(() => decodeDcanAnchor(dcan.subarray(0, 64)), /65 bytes/);
});

