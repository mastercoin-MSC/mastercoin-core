import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { bytesToHex, sha256 } from "../crypto_secp256k1.js";
import {
  DEFAULT_DRAFT_PK,
  MAX_I64,
  MAINNET_EXODUS_ADDRESS,
  RETIRED_PREFIXES,
  TESTNET_EXODUS_ADDRESS,
  computeDraftCheckoutDigest,
  computeSubscriptionMandateDigest,
  encodeDraftPayUri,
  encodeStrictRfc3986,
  parseDraftPayUri,
  receiptMerkleSplit,
  rfc9162ChainLeafHash,
  rfc9162LeafHash,
  rfc9162NodeHash,
  validateDraftCheckout,
  validateSubscriptionMandate,
  verifyCommerceReceipt,
} from "../uri_parser.js";
import {
  ALLOWED_DAPP_METHODS,
  PENDING_TTL_MS,
  STORAGE_CONSUMED_MANDATES,
  STORAGE_PENDING_DRAFT,
  STORAGE_PENDING_MANDATE,
  handleDappRequest,
  updateBadge,
} from "../background.js";
import {
  DRAFT_WARNING_BANNER,
  SIGNET_ASSET_PROPERTY_MAP,
  STORAGE_APPROVED_DRAFT,
  STORAGE_APPROVED_MANDATE,
  approvePendingDraftCheckout,
  approvePendingSubscriptionMandate,
  buildDraftCheckoutViewModel,
  buildSignetSendFromApprovedCheckout,
  buildSubscriptionMandateViewModel,
  computeSignetReviewDigest,
  executeSignetCheckoutSign,
  rejectPendingDraftCheckout,
  rejectPendingSubscriptionMandate,
  renderDraftPending,
  renderMandatePending,
  reviewSignetCheckoutSign,
} from "../popup.js";
import { requireSignetSendSupport } from "../wasm_client.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const EXT_DIR = path.resolve(__dirname, "..");

// Standard generator G compressed pubkey (valid on-curve secp256k1 point).
const VALID_PK = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const MAINNET_ADDR = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
const SIGNET_UNIFIED_ADDR = "smsc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq2c4m8e";
const MAINNET_UNIFIED_ADDR = "msc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq9p3x2a";
const NOW_MS = 1_780_000_000_000;
const NOW_UNIX = Math.floor(NOW_MS / 1000);
const FUTURE_EXP = NOW_UNIX + 3600;
const MEMO_HEX = "ab".repeat(32);

function makeMemoryStorage(initial = {}) {
  const data = { ...initial };
  return {
    async get(key) {
      return { [key]: data[key] };
    },
    async set(patch) {
      Object.assign(data, patch);
    },
    raw: data,
  };
}

function bgDeps(mem, nowMs = NOW_MS, extra = {}) {
  let seq = 0;
  return {
    getStore: async (k, fb) => (await mem.get(k))[k] ?? fb,
    setStore: (obj) => mem.set(obj),
    updateBadge: async () => {},
    now: () => nowMs,
    generateRequestId: () => {
      seq += 1;
      return seq.toString(16).padStart(32, "0");
    },
    ...extra,
  };
}

// Helper: build an RFC 9162 §2.1 binary Merkle tree and inclusion path in pure JS.
function buildRfc9162Tree(leafHashes) {
  function mth(slice) {
    if (slice.length === 1) return slice[0];
    const k = receiptMerkleSplit(slice.length);
    return rfc9162NodeHash(mth(slice.slice(0, k)), mth(slice.slice(k)));
  }
  function pathFor(index, slice, out = []) {
    if (slice.length <= 1) return out;
    const k = receiptMerkleSplit(slice.length);
    if (index < k) {
      pathFor(index, slice.slice(0, k), out);
      out.push(bytesToHex(mth(slice.slice(k))));
    } else {
      pathFor(index - k, slice.slice(k), out);
      out.push(bytesToHex(mth(slice.slice(0, k))));
    }
    return out;
  }
  return {
    rootHex: bytesToHex(mth(leafHashes)),
    proofHex: (index) => pathFor(index, leafHashes, []),
  };
}

function makeMiniDom() {
  class FakeClassList {
    constructor() { this.set = new Set(); }
    add(...c) { c.forEach((x) => this.set.add(x)); }
    remove(...c) { c.forEach((x) => this.set.delete(x)); }
    contains(c) { return this.set.has(c); }
  }
  class FakeElement {
    constructor(tag, id = null) {
      this.tagName = tag.toUpperCase();
      this.id = id;
      this.className = "";
      this.classList = new FakeClassList();
      this.dataset = {};
      this.children = [];
      this.listeners = new Map();
      this._textContent = "";
      this.value = "";
    }
    get textContent() { return this._textContent; }
    set textContent(v) {
      this._textContent = String(v);
      if (v === "") this.children = [];
    }
    append(...nodes) {
      for (const n of nodes) this.children.push(n);
    }
    addEventListener(ev, fn) {
      if (!this.listeners.has(ev)) this.listeners.set(ev, []);
      this.listeners.get(ev).push(fn);
    }
    async dispatch(ev) {
      for (const fn of this.listeners.get(ev) || []) {
        await fn();
      }
    }
    findAll(pred, acc = []) {
      if (pred(this)) acc.push(this);
      for (const c of this.children) {
        if (c && typeof c === "object" && c.findAll) c.findAll(pred, acc);
      }
      return acc;
    }
  }
  const byId = new Map();
  const reg = (tag, id) => {
    const el = new FakeElement(tag, id);
    byId.set(id, el);
    return el;
  };
  reg("section", "draft-checkout-section");
  reg("div", "draft-pending-list");
  reg("section", "mandate-section");
  reg("div", "mandate-pending-list");
  return {
    getElementById: (id) => byId.get(id) || null,
    createElement: (tag) => new FakeElement(tag),
  };
}

// ---------------------------------------------------------------------------
// 1. Canonical mastercoin-draft://pay? parsing & adversarial rejection
// ---------------------------------------------------------------------------

test("parseDraftPayUri parses canonical merchant-bridge and POS draft URIs with draft=true, signatureVerified=false", () => {
  // Merchant Bridge style (placeholder all-zero pk + exp=1 sentinel)
  const bridgeUri = encodeDraftPayUri({
    pk: DEFAULT_DRAFT_PK,
    asset: "USD",
    amt: "2499",
    net: "mainnet",
    rails: ["btc-ln", "msc-shielded"],
    exp: 1,
    memo: MEMO_HEX,
  });
  const parsedBridge = parseDraftPayUri(bridgeUri, { nowUnix: NOW_UNIX });
  assert.equal(parsedBridge.kind, "draft_pay");
  assert.equal(parsedBridge.draft, true);
  assert.equal(parsedBridge.signatureVerified, false);
  assert.equal(parsedBridge.pk_is_placeholder, true);
  assert.equal(parsedBridge.exp_is_placeholder, true);
  assert.equal(parsedBridge.amt, "2499");
  assert.equal(parsedBridge.net, "mainnet");
  assert.deepEqual(parsedBridge.rails, ["btc-ln", "msc-shielded"]);

  // Live POS draft with real compressed pubkey, exact MAX_I64 BigInt amount, recipient, and RFC 3986 label
  const posUri = encodeDraftPayUri({
    pk: VALID_PK,
    asset: "MSC",
    amt: MAX_I64.toString(),
    net: "mainnet",
    rails: ["msc-l1", "btc-ln"],
    exp: FUTURE_EXP,
    recipient: MAINNET_UNIFIED_ADDR,
    label: "Acme Coffee & Tea #42",
  });
  assert.ok(posUri.includes(`&label=${encodeStrictRfc3986("Acme Coffee & Tea #42")}`));
  const parsedPos = parseDraftPayUri(posUri, { nowUnix: NOW_UNIX, expectedNetwork: "mainnet" });
  assert.equal(parsedPos.kind, "draft_pay");
  assert.equal(parsedPos.draft, true);
  assert.equal(parsedPos.signatureVerified, false);
  assert.equal(parsedPos.pk_is_placeholder, false);
  assert.equal(parsedPos.amt, MAX_I64.toString());
  assert.equal(parsedPos.recipient, MAINNET_UNIFIED_ADDR);
  assert.equal(parsedPos.label, "Acme Coffee & Tea #42");
});

test("parseDraftPayUri & validateDraftCheckout block draft spoofing, retired prefixes, RFC 3986 bypass, and cross-network mismatch", () => {
  const validUri = encodeDraftPayUri({
    pk: VALID_PK,
    asset: "USD",
    amt: "5000",
    net: "mainnet",
    rails: ["btc-ln"],
    exp: FUTURE_EXP,
    recipient: MAINNET_ADDR,
    label: "Corner Store",
  });

  // Draft spoofing as signed
  assert.throws(
    () => parseDraftPayUri(validUri.replace("mastercoin-draft://", "mastercoin://")),
    /must start with mastercoin-draft:\/\/pay\?/
  );
  assert.equal(
    validateDraftCheckout({
      scheme: "mastercoin-draft",
      kind: "draft_pay",
      draft: true,
      signatureVerified: true,
      pk: VALID_PK,
      asset: "USD",
      amt: "5000",
      net: "mainnet",
      rails: ["btc-ln"],
      exp: FUTURE_EXP,
    }).ok,
    false
  );
  assert.equal(
    validateDraftCheckout({
      scheme: "mastercoin-draft",
      kind: "pay",
      pk: VALID_PK,
      asset: "USD",
      amt: "5000",
      net: "mainnet",
      rails: ["btc-ln"],
      exp: FUTURE_EXP,
    }).ok,
    false
  );
  assert.equal(
    validateDraftCheckout({
      pk: VALID_PK,
      asset: "USD",
      amt: "5000",
      net: "mainnet",
      rails: ["btc-ln"],
      exp: FUTURE_EXP,
      sig: "30440220" + "11".repeat(32) + "0220" + "22".repeat(32),
    }).ok,
    false
  );

  // Retired prefixes rejected in recipient & asset
  for (const prefix of RETIRED_PREFIXES) {
    const retiredAddr = `${prefix}qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq`;
    const res = validateDraftCheckout(
      {
        pk: VALID_PK,
        asset: "USD",
        amt: "1000",
        net: "mainnet",
        rails: ["msc-l1"],
        exp: FUTURE_EXP,
        recipient: retiredAddr,
      },
      { nowUnix: NOW_UNIX }
    );
    assert.equal(res.ok, false, `retired prefix ${prefix} must be rejected`);
    assert.match(res.error, /retired address prefix/i);
  }

  // Exodus addresses rejected
  for (const exodus of [MAINNET_EXODUS_ADDRESS, TESTNET_EXODUS_ADDRESS]) {
    const res = validateDraftCheckout(
      {
        pk: VALID_PK,
        asset: "USD",
        amt: "1000",
        net: exodus === MAINNET_EXODUS_ADDRESS ? "mainnet" : "signet",
        rails: ["msc-l1"],
        exp: FUTURE_EXP,
        recipient: exodus,
      },
      { nowUnix: NOW_UNIX }
    );
    assert.equal(res.ok, false);
    assert.match(res.error, /ExodusAddress/i);
  }

  // Cross-network mismatch
  assert.throws(
    () => parseDraftPayUri(validUri, { nowUnix: NOW_UNIX, expectedNetwork: "signet" }),
    /mismatches expected network/i
  );
  const crossNetRec = validateDraftCheckout(
    {
      pk: VALID_PK,
      asset: "USD",
      amt: "1000",
      net: "mainnet",
      rails: ["msc-l1"],
      exp: FUTURE_EXP,
      recipient: SIGNET_UNIFIED_ADDR,
    },
    { nowUnix: NOW_UNIX }
  );
  assert.equal(crossNetRec.ok, false);
  assert.match(crossNetRec.error, /mismatches expected network/i);

  // Non-canonical order, duplicate key, unknown key, control char, RFC 3986 violations
  const badOrder = `mastercoin-draft://pay?asset=USD&pk=${VALID_PK}&amt=100&net=mainnet&rails=btc-ln&exp=${FUTURE_EXP}&cs=00000000`;
  assert.throws(() => parseDraftPayUri(badOrder, { nowUnix: NOW_UNIX }));
  assert.throws(() => parseDraftPayUri(`${validUri}\n`, { nowUnix: NOW_UNIX }), /printable ASCII/);
  assert.throws(() => parseDraftPayUri(validUri.replace("Corner%20Store", "Corner%2store"), { nowUnix: NOW_UNIX }));
  assert.throws(() => parseDraftPayUri(validUri.replace("Corner%20Store", "%43orner%20Store"), { nowUnix: NOW_UNIX }));
  assert.throws(() => parseDraftPayUri(validUri.replace("Corner%20Store", "Corner+Store"), { nowUnix: NOW_UNIX }));

  // Amount bounds (0 and MAX_I64 + 1)
  assert.equal(
    validateDraftCheckout({
      pk: VALID_PK,
      asset: "USD",
      amt: "0",
      net: "mainnet",
      rails: ["btc-ln"],
      exp: FUTURE_EXP,
    }).ok,
    false
  );
  assert.equal(
    validateDraftCheckout({
      pk: VALID_PK,
      asset: "USD",
      amt: (MAX_I64 + 1n).toString(),
      net: "mainnet",
      rails: ["btc-ln"],
      exp: FUTURE_EXP,
    }).ok,
    false
  );
});

// ---------------------------------------------------------------------------
// 2. validateSubscriptionMandate matching subscriptions.rs bounds
// ---------------------------------------------------------------------------

test("validateSubscriptionMandate enforces protocolFeeBps===0, BigInt caps, intervals, and non-retired recipients", () => {
  const baseMandate = {
    version: 1,
    mandateId: "11".repeat(32),
    merchantPubkey: VALID_PK,
    recipient: MAINNET_UNIFIED_ADDR,
    network: "mainnet",
    propertyId: 31,
    asset: "USD",
    maxPerPeriodAtomic: "15000000",
    maxLifetimeAtomic: "180000000",
    periodSeconds: 2_592_000, // 30 days
    maxRenewals: 12,
    startUnix: NOW_UNIX,
    expiresAtUnix: NOW_UNIX + 31_536_000,
    merchantLabel: "Mastercoin News Pro",
    protocolFeeBps: 0,
    autoApproveUnderCap: false,
  };

  const ok = validateSubscriptionMandate(baseMandate, { nowUnix: NOW_UNIX, expectedNetwork: "mainnet" });
  assert.equal(ok.ok, true);
  assert.equal(ok.value.protocol_fee_bps, 0);
  assert.equal(ok.value.max_per_period_atomic, "15000000");
  assert.equal(ok.value.max_lifetime_atomic, "180000000");
  assert.equal(ok.value.worst_case_spend_atomic, "180000000");

  // Non-zero protocolFeeBps rejected (zero-tollman invariant)
  for (const badFee of [1, 50, -1, "0", true]) {
    const r = validateSubscriptionMandate({ ...baseMandate, protocolFeeBps: badFee }, { nowUnix: NOW_UNIX });
    assert.equal(r.ok, false, `protocolFeeBps=${String(badFee)} must be rejected`);
    assert.match(r.error, /Zero-tollman violation/i);
  }

  // Spend-cap bypass: lifetime < per-period, zero cap, overflow MAX_I64
  assert.equal(
    validateSubscriptionMandate(
      { ...baseMandate, maxPerPeriodAtomic: "20000000", maxLifetimeAtomic: "15000000" },
      { nowUnix: NOW_UNIX }
    ).ok,
    false
  );
  assert.equal(
    validateSubscriptionMandate(
      { ...baseMandate, maxPerPeriodAtomic: "0" },
      { nowUnix: NOW_UNIX }
    ).ok,
    false
  );
  assert.equal(
    validateSubscriptionMandate(
      { ...baseMandate, maxLifetimeAtomic: (MAX_I64 + 1n).toString() },
      { nowUnix: NOW_UNIX }
    ).ok,
    false
  );

  // Interval and maxRenewals bounds matching subscriptions.rs
  assert.equal(validateSubscriptionMandate({ ...baseMandate, periodSeconds: 59 }, { nowUnix: NOW_UNIX }).ok, false);
  assert.equal(validateSubscriptionMandate({ ...baseMandate, periodSeconds: 31_536_001 }, { nowUnix: NOW_UNIX }).ok, false);
  assert.equal(validateSubscriptionMandate({ ...baseMandate, maxRenewals: 0 }, { nowUnix: NOW_UNIX }).ok, false);
  assert.equal(validateSubscriptionMandate({ ...baseMandate, maxRenewals: 4097 }, { nowUnix: NOW_UNIX }).ok, false);

  // Retired prefix, Exodus, cross-network mismatch, unknown keys
  for (const prefix of RETIRED_PREFIXES) {
    const r = validateSubscriptionMandate(
      { ...baseMandate, recipient: `${prefix}qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq` },
      { nowUnix: NOW_UNIX }
    );
    assert.equal(r.ok, false);
    assert.match(r.error, /retired address prefix/i);
  }
  assert.equal(
    validateSubscriptionMandate({ ...baseMandate, recipient: MAINNET_EXODUS_ADDRESS }, { nowUnix: NOW_UNIX }).ok,
    false
  );
  assert.equal(
    validateSubscriptionMandate(baseMandate, { nowUnix: NOW_UNIX, expectedNetwork: "signet" }).ok,
    false
  );
  assert.equal(
    validateSubscriptionMandate({ ...baseMandate, evilExtra: true }, { nowUnix: NOW_UNIX }).ok,
    false
  );
});

// ---------------------------------------------------------------------------
// 3. Offline RFC 9162 SHA-256 (0x00/0x01) Commerce Receipt Verification
// ---------------------------------------------------------------------------

test("verifyCommerceReceipt verifies RFC 9162 0x00/0x01 Merkle inclusion proof & exact BigInt conservation, and rejects tampering", () => {
  // Non-power-of-two tree (count = 5) using Mastercoin journal chain_hash leaves
  const chainHashes = [0, 1, 2, 3, 4].map((i) =>
    bytesToHex(sha256(new TextEncoder().encode(`journal-entry-${i}`)))
  );
  const leafHashes = chainHashes.map((h) => rfc9162ChainLeafHash(h));
  const tree = buildRfc9162Tree(leafHashes);

  for (const idx of [0, 2, 4]) {
    const res = verifyCommerceReceipt({
      merkleRoot: tree.rootHex,
      index: idx,
      count: 5,
      chainHash: chainHashes[idx],
      proof: tree.proofHex(idx),
      totalAtomic: "9007199254740999", // > Number.MAX_SAFE_INTEGER (tests exact BigInt)
      splits: [
        { recipient: MAINNET_UNIFIED_ADDR, amountAtomic: "9007199254740900" },
        { recipient: MAINNET_ADDR, amountAtomic: "99" },
      ],
      protocolFeeBps: 0,
    });
    assert.equal(res.ok, true, `index ${idx} must verify cleanly`);
    assert.equal(res.value.valid, true);
    assert.equal(res.value.computed_root, tree.rootHex);
    assert.equal(res.value.total_atomic, "9007199254740999");
  }

  // Raw RFC 9162 leafPayload + payout/refund/fee conservation
  const rawLeaves = ["tx-a", "tx-b", "tx-c"].map((s) =>
    rfc9162LeafHash(new TextEncoder().encode(s))
  );
  const rawTree = buildRfc9162Tree(rawLeaves);
  const rawRes = verifyCommerceReceipt({
    merkle_root: rawTree.rootHex,
    index: 1,
    count: 3,
    leaf_payload: "tx-b",
    proof: rawTree.proofHex(1),
    total_atomic: "100000",
    seller_payout_atomic: "95000",
    buyer_refund_atomic: "5000",
    captured_fee_atomic: "0",
  });
  assert.equal(rawRes.ok, true);

  // Tampered Merkle proof sibling rejected
  const tamperedProof = [...tree.proofHex(2)];
  tamperedProof[0] = "ff".repeat(32);
  assert.equal(
    verifyCommerceReceipt({
      merkleRoot: tree.rootHex,
      index: 2,
      count: 5,
      chainHash: chainHashes[2],
      proof: tamperedProof,
      totalAtomic: "100",
      splits: [{ amountAtomic: "100" }],
    }).ok,
    false
  );

  // Wrong proof depth rejected
  assert.equal(
    verifyCommerceReceipt({
      merkleRoot: tree.rootHex,
      index: 2,
      count: 5,
      chainHash: chainHashes[2],
      proof: tree.proofHex(2).slice(0, -1),
      totalAtomic: "100",
      splits: [{ amountAtomic: "100" }],
    }).ok,
    false
  );

  // BigInt conservation failure (off by 1 willet) rejected
  assert.equal(
    verifyCommerceReceipt({
      merkleRoot: tree.rootHex,
      index: 2,
      count: 5,
      chainHash: chainHashes[2],
      proof: tree.proofHex(2),
      totalAtomic: "9007199254740999",
      splits: [
        { amountAtomic: "9007199254740900" },
        { amountAtomic: "98" },
      ],
    }).ok,
    false
  );

  // Non-zero protocolFeeBps and retired prefix recipient rejected
  assert.equal(
    verifyCommerceReceipt({
      merkleRoot: tree.rootHex,
      index: 2,
      count: 5,
      chainHash: chainHashes[2],
      proof: tree.proofHex(2),
      totalAtomic: "100",
      splits: [{ amountAtomic: "100" }],
      protocolFeeBps: 10,
    }).ok,
    false
  );
  assert.equal(
    verifyCommerceReceipt({
      merkleRoot: tree.rootHex,
      index: 2,
      count: 5,
      chainHash: chainHashes[2],
      proof: tree.proofHex(2),
      totalAtomic: "100",
      splits: [{ recipient: "mscp1retiredaddress", amountAtomic: "100" }],
    }).ok,
    false
  );
});

// ---------------------------------------------------------------------------
// 4. E2E background.js + popup.js TOCTOU, warning banner, badge, & offline RPC
// ---------------------------------------------------------------------------

test("E2E requestDraftCheckout -> popup warning banner -> TOCTOU digest-pinned approval & substitution defense", async () => {
  const mem = makeMemoryStorage();
  const origin = "https://pos.merchant.example";
  const draftUri = encodeDraftPayUri({
    pk: VALID_PK,
    asset: "USD",
    amt: "4200",
    net: "mainnet",
    rails: ["btc-ln", "msc-shielded"],
    exp: FUTURE_EXP,
    recipient: MAINNET_UNIFIED_ADDR,
    label: "Local Bakery",
  });

  // 1. dApp queues draft checkout — NEVER auto-signed!
  const q1 = await handleDappRequest(
    origin,
    "mastercoin_requestDraftCheckout",
    { draft: draftUri },
    bgDeps(mem, NOW_MS)
  );
  assert.equal(q1.ok, false);
  assert.match(q1.error, /UNVERIFIED MERCHANT DRAFT pending user approval/i);

  // Silent overwrite blocked
  const qDup = await handleDappRequest(
    origin,
    "mastercoin_requestDraftCheckout",
    { draft: draftUri },
    bgDeps(mem, NOW_MS + 1000)
  );
  assert.equal(qDup.ok, false);
  assert.match(qDup.error, /active pending draft checkout already exists/i);

  const pending = mem.raw[STORAGE_PENDING_DRAFT][origin];
  assert.ok(pending);
  assert.equal(pending.draft.draft, true);
  assert.equal(pending.draft.signatureVerified, false);

  // 2. Popup renders prominent UNVERIFIED MERCHANT DRAFT warning banner
  const doc = makeMiniDom();
  await renderDraftPending({
    doc,
    storageApi: mem,
    now: () => NOW_MS + 2000,
    isUnlocked: true,
    showBanner: () => {},
    refresh: async () => {},
  });
  const list = doc.getElementById("draft-pending-list");
  assert.equal(list.children.length, 1);
  const banner = list.children[0].findAll((el) => el.dataset.role === "draft-warning-banner")[0];
  assert.equal(banner.textContent, DRAFT_WARNING_BANNER);
  assert.equal(list.children[0].findAll((el) => el.dataset.role === "confirm-draft-btn").length, 1);

  // 3. Locked vault cannot approve
  const lockedRes = await approvePendingDraftCheckout(
    origin,
    pending.request_id,
    pending.draft_digest,
    { selectedRail: "btc-ln" },
    { storageApi: mem, isUnlocked: false, now: () => NOW_MS + 2000 }
  );
  assert.equal(lockedRes.ok, false);
  assert.match(lockedRes.error, /Unlock your vault/i);

  // 4. TOCTOU digest substitution refused
  const wrongDigestRes = await approvePendingDraftCheckout(
    origin,
    pending.request_id,
    "f".repeat(64),
    { selectedRail: "btc-ln" },
    { storageApi: mem, isUnlocked: true, now: () => NOW_MS + 2000 }
  );
  assert.equal(wrongDigestRes.ok, false);
  assert.match(wrongDigestRes.error, /TOCTOU/i);

  // 5. Storage tampering (amount mutated after queueing) caught by recomputed digest
  const originalAmt = mem.raw[STORAGE_PENDING_DRAFT][origin].draft.amt;
  mem.raw[STORAGE_PENDING_DRAFT][origin].draft.amt = "9999999";
  const tamperRes = await approvePendingDraftCheckout(
    origin,
    pending.request_id,
    pending.draft_digest,
    { selectedRail: "btc-ln" },
    { storageApi: mem, isUnlocked: true, now: () => NOW_MS + 2000 }
  );
  assert.equal(tamperRes.ok, false);
  // Restore original valid amount and approve cleanly
  mem.raw[STORAGE_PENDING_DRAFT][origin].draft.amt = originalAmt;

  const okRes = await approvePendingDraftCheckout(
    origin,
    pending.request_id,
    pending.draft_digest,
    { selectedRail: "msc-shielded" },
    { storageApi: mem, isUnlocked: true, now: () => NOW_MS + 2000 }
  );
  assert.equal(okRes.ok, true);
  assert.equal(okRes.value.draft, true);
  assert.equal(okRes.value.signatureVerified, false);
  assert.equal(okRes.value.selected_rail, "msc-shielded");
  assert.equal(mem.raw[STORAGE_PENDING_DRAFT][origin], undefined);
  assert.ok(mem.raw[STORAGE_APPROVED_DRAFT][origin]);

  // Reject path works cleanly on a fresh draft
  await handleDappRequest(origin, "mastercoin_requestDraftCheckout", { draft: draftUri }, bgDeps(mem, NOW_MS + 3000));
  const pending2 = mem.raw[STORAGE_PENDING_DRAFT][origin];
  const rej = await rejectPendingDraftCheckout(origin, pending2.request_id, { storageApi: mem });
  assert.equal(rej.ok, true);
  assert.equal(mem.raw[STORAGE_PENDING_DRAFT][origin], undefined);
});

test("E2E requestSubscriptionMandate -> popup caps & 0% fee -> TOCTOU approval, badge count, and offline verifyCommerceReceipt", async () => {
  const mem = makeMemoryStorage();
  const origin = "https://subs.merchant.example";
  const mandate = {
    version: 1,
    mandateId: "22".repeat(32),
    merchantPubkey: VALID_PK,
    recipient: MAINNET_UNIFIED_ADDR,
    network: "mainnet",
    propertyId: 31,
    asset: "USD",
    maxPerPeriodAtomic: "999",
    maxLifetimeAtomic: "11988",
    periodSeconds: 2_592_000,
    maxRenewals: 12,
    merchantLabel: "Zero-Tollman Cloud",
    protocolFeeBps: 0,
  };

  // Non-zero protocol fee rejected before queueing
  const badFeeReq = await handleDappRequest(
    origin,
    "mastercoin_requestSubscriptionMandate",
    { mandate: { ...mandate, protocolFeeBps: 25 } },
    bgDeps(mem, NOW_MS)
  );
  assert.equal(badFeeReq.ok, false);
  assert.match(badFeeReq.error, /Zero-tollman violation/i);
  assert.equal(mem.raw[STORAGE_PENDING_MANDATE], undefined);

  // Valid mandate queues TOCTOU digest-pinned approval
  const q = await handleDappRequest(
    origin,
    "mastercoin_requestSubscriptionMandate",
    { mandate },
    bgDeps(mem, NOW_MS)
  );
  assert.equal(q.ok, false);
  assert.match(q.error, /Subscription mandate pending user approval/i);

  const pending = mem.raw[STORAGE_PENDING_MANDATE][origin];
  assert.equal(pending.mandate_digest, computeSubscriptionMandateDigest(pending.mandate));

  // Badge counts pending mandate
  let badgeText = "";
  const badgeCount = await updateBadge({
    getStore: async (k, fb) => (await mem.get(k))[k] ?? fb,
    action: {
      async setBadgeText({ text }) { badgeText = text; },
      async setBadgeBackgroundColor() {},
    },
    now: () => NOW_MS + 1000,
  });
  assert.equal(badgeCount, 1);
  assert.equal(badgeText, "1");

  // Popup renders per-cycle cap, lifetime cap, interval, and 0% Protocol Fee
  const doc = makeMiniDom();
  await renderMandatePending({
    doc,
    storageApi: mem,
    now: () => NOW_MS + 1000,
    isUnlocked: true,
    showBanner: () => {},
    refresh: async () => {},
  });
  const list = doc.getElementById("mandate-pending-list");
  assert.equal(list.children.length, 1);
  const feeBadge = list.children[0].findAll((el) => el.dataset.role === "mandate-fee-badge")[0];
  assert.equal(feeBadge.textContent, "0% Protocol Fee");
  const detail = list.children[0].findAll((el) => el.dataset.role === "mandate-detail")[0];
  assert.match(detail.textContent, /per-cycle cap 999/);
  assert.match(detail.textContent, /lifetime cap 11988/);
  assert.match(detail.textContent, /interval 2592000s/);
  assert.match(detail.textContent, /0% protocol fee/);

  // TOCTOU digest substitution refused
  const badApprove = await approvePendingSubscriptionMandate(
    origin,
    pending.request_id,
    "0".repeat(64),
    { storageApi: mem, isUnlocked: true, now: () => NOW_MS + 1000 }
  );
  assert.equal(badApprove.ok, false);
  assert.match(badApprove.error, /TOCTOU/i);

  // Valid approval succeeds
  const okApprove = await approvePendingSubscriptionMandate(
    origin,
    pending.request_id,
    pending.mandate_digest,
    { storageApi: mem, isUnlocked: true, now: () => NOW_MS + 1000 }
  );
  assert.equal(okApprove.ok, true);
  assert.equal(okApprove.value.protocol_fee_bps, 0);
  assert.ok(mem.raw[STORAGE_APPROVED_MANDATE][origin]);
  assert.ok(mem.raw[STORAGE_CONSUMED_MANDATES][pending.mandate_digest]);

  // Reject path works on a fresh mandate
  const freshMandate = { ...mandate, mandateId: "33".repeat(32) };
  await handleDappRequest(origin, "mastercoin_requestSubscriptionMandate", { mandate: freshMandate }, bgDeps(mem, NOW_MS + 2000));
  const pending2 = mem.raw[STORAGE_PENDING_MANDATE][origin];
  const rej = await rejectPendingSubscriptionMandate(origin, pending2.request_id, { storageApi: mem });
  assert.equal(rej.ok, true);
  assert.equal(mem.raw[STORAGE_PENDING_MANDATE][origin], undefined);

  // Read-only offline mastercoin_verifyCommerceReceipt (no popup, no storage write)
  const leafHash = rfc9162LeafHash(new TextEncoder().encode("receipt-leaf-0"));
  const tree = buildRfc9162Tree([leafHash]);
  const receiptOk = await handleDappRequest(
    origin,
    "mastercoin_verifyCommerceReceipt",
    {
      receipt: {
        merkleRoot: tree.rootHex,
        index: 0,
        count: 1,
        leafPayload: "receipt-leaf-0",
        proof: [],
        totalAtomic: "5000",
        splits: [{ recipient: MAINNET_ADDR, amountAtomic: "5000" }],
      },
    },
    bgDeps(mem, NOW_MS + 3000)
  );
  assert.equal(receiptOk.ok, true);
  assert.equal(receiptOk.result.valid, true);
  assert.equal(receiptOk.result.total_atomic, "5000");

  const receiptBad = await handleDappRequest(
    origin,
    "mastercoin_verifyCommerceReceipt",
    {
      receipt: {
        merkleRoot: "aa".repeat(32),
        index: 0,
        count: 1,
        leafPayload: "receipt-leaf-0",
        proof: [],
        totalAtomic: "5000",
        splits: [{ recipient: MAINNET_ADDR, amountAtomic: "5000" }],
      },
    },
    bgDeps(mem, NOW_MS + 3000)
  );
  assert.equal(receiptBad.ok, false);
  assert.match(receiptBad.error, /Merkle root mismatch/i);
});

test("static hygiene: allowlist parity across inpage/content/background, warning banner in popup.html, and zero innerHTML", () => {
  const inpageSrc = fs.readFileSync(path.join(EXT_DIR, "inpage.js"), "utf8");
  const contentSrc = fs.readFileSync(path.join(EXT_DIR, "content.js"), "utf8");
  const popupHtml = fs.readFileSync(path.join(EXT_DIR, "popup.html"), "utf8");

  for (const method of [
    "mastercoin_requestDraftCheckout",
    "mastercoin_requestSubscriptionMandate",
    "mastercoin_verifyCommerceReceipt",
  ]) {
    assert.equal(ALLOWED_DAPP_METHODS.has(method), true, `background allowlist missing ${method}`);
    assert.ok(contentSrc.includes(`"${method}"`), `content.js allowlist missing ${method}`);
    assert.ok(inpageSrc.includes(method), `inpage.js missing ${method}`);
  }
  for (const fn of ["requestDraftCheckout", "requestSubscriptionMandate", "verifyCommerceReceipt"]) {
    assert.ok(inpageSrc.includes(fn), `inpage.js missing window.mastercoin.${fn}`);
  }
  assert.ok(popupHtml.includes('id="draft-checkout-section"'));
  assert.ok(popupHtml.includes('id="mandate-section"'));
  assert.ok(popupHtml.includes("UNVERIFIED MERCHANT DRAFT — verify recipient &amp; amount before paying"));
  assert.doesNotMatch(popupHtml, /\son\w+\s*=/);
  assert.doesNotMatch(popupHtml, /style\s*=\s*"/);

  // Pure view model sanity checks
  const draftVm = buildDraftCheckoutViewModel(
    encodeDraftPayUri({
      pk: DEFAULT_DRAFT_PK,
      asset: "USD",
      amt: "100",
      net: "mainnet",
      rails: ["btc-ln"],
      exp: 1,
    })
  );
  assert.equal(draftVm.ok, true);
  assert.equal(draftVm.value.warning_banner, DRAFT_WARNING_BANNER);
  assert.equal(draftVm.value.draft_digest, computeDraftCheckoutDigest(draftVm.value));

  const mandateVm = buildSubscriptionMandateViewModel({
    recipient: MAINNET_UNIFIED_ADDR,
    network: "mainnet",
    maxPerPeriodAtomic: "1000",
    maxLifetimeAtomic: "12000",
    periodSeconds: 86400,
    merchantLabel: "Daily News",
    protocolFeeBps: 0,
  });
  assert.equal(mandateVm.ok, true);
  assert.equal(mandateVm.value.protocol_fee_label, "0% Protocol Fee");
  assert.equal(mandateVm.value.mandate_digest, computeSubscriptionMandateDigest(mandateVm.value));

  // Suppress unused import check on PENDING_TTL_MS by asserting it is 10 minutes.
  assert.equal(PENDING_TTL_MS, 10 * 60 * 1000);

  // Signet experimental sign section checks
  assert.ok(popupHtml.includes('id="signet-sign-section"'));
  assert.ok(popupHtml.includes('id="btn-signet-review"'));
  assert.ok(popupHtml.includes('id="btn-signet-sign"'));
  assert.ok(popupHtml.includes('id="signet-signed-hex"'));
  assert.ok(popupHtml.includes("never auto-broadcasts"));
});

// ---------------------------------------------------------------------------
// Experimental Signet/Regtest Checkout Signing Pipeline (Raw Hex Only)
// ---------------------------------------------------------------------------

function makeMockSignetWasm() {
  const buildCalls = [];
  const signCalls = [];
  return {
    buildCalls,
    signCalls,
    e: {
      wasm_signet_build_send() {},
      wasm_signet_sign_send() {},
      wasm_signet_wallet_addresses() {},
    },
    hasSignetSendSupport() {
      return true;
    },
    signetWalletAddresses(handle, network = "signet") {
      return {
        ok: true,
        network,
        handle,
        receive: { p2pkh: { address: "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn" } },
        change: { p2pkh: { address: "n1ZCYg9YXtB5XCZazLxSmPDa8iwJRZHhGx" } },
      };
    },
    signetBuildSend(params) {
      buildCalls.push(params);
      return {
        ok: true,
        unsigned_tx_hex: "0200000001" + "aa".repeat(16),
        fee_sats: 225,
        change_sats: 49775,
        summary: `Unsigned ${params.kind} to ${params.to}`,
      };
    },
    signetSignSend(params) {
      signCalls.push(params);
      return {
        ok: true,
        signed_tx_hex: "020000000001" + "bb".repeat(20),
        txid: "cc".repeat(32),
      };
    },
  };
}

test("Signet experimental signing: BTC draft end-to-end (request -> approve -> review -> sign)", async () => {
  const mem = makeMemoryStorage();
  const origin = "https://pos.mastercoin.test";
  const signetBtcRecip = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";
  const signetChange = "tb1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq9e75rs";
  const utxos = [
    {
      txid: "11".repeat(32),
      vout: 0,
      value_sats: 100_000,
      script_pubkey: "0014" + "22".repeat(20),
    },
  ];
  const uri = encodeDraftPayUri({
    pk: DEFAULT_DRAFT_PK,
    asset: "BTC",
    amt: "50000",
    net: "signet",
    rails: ["btc-l1"],
    exp: FUTURE_EXP,
    recipient: signetBtcRecip,
  });
  const queued = await handleDappRequest(
    origin,
    "mastercoin_requestDraftCheckout",
    { draft: uri },
    bgDeps(mem, NOW_MS)
  );
  assert.equal(queued.ok, false);
  assert.match(queued.error, /UNVERIFIED MERCHANT DRAFT pending user approval/i);

  const pendingEntry = (await mem.get(STORAGE_PENDING_DRAFT))[STORAGE_PENDING_DRAFT][origin];
  const approved = await approvePendingDraftCheckout(
    origin,
    pendingEntry.request_id,
    pendingEntry.draft_digest,
    {},
    { storageApi: mem, isUnlocked: true, now: () => NOW_MS + 1000 }
  );
  assert.equal(approved.ok, true);
  assert.equal(approved.value.status, "user-confirmed-draft");

  const mockWasm = makeMockSignetWasm();
  const opts = { handle: 7, utxos, changeAddress: signetChange, feeRateSatVb: 2 };
  const reviewed = reviewSignetCheckoutSign(approved.value, opts, { wasm: mockWasm });
  assert.equal(reviewed.ok, true);
  assert.equal(mockWasm.buildCalls.length, 1);
  assert.equal(mockWasm.signCalls.length, 0);
  assert.notEqual(
    reviewed.review_digest,
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
  );
  assert.equal(
    reviewed.review_digest,
    computeSignetReviewDigest(approved.value.draft_digest, reviewed.params)
  );

  const signed = executeSignetCheckoutSign(
    approved.value,
    opts,
    reviewed.review_digest,
    { wasm: mockWasm }
  );
  assert.equal(signed.ok, true);
  assert.equal(mockWasm.signCalls.length, 1);
  assert.equal(signed.network, "signet");
  assert.match(signed.signed_tx_hex, /^020000000001/);
  assert.match(signed.broadcast_note, /never auto-broadcasts/i);
});

test("Signet experimental signing: Omni Simple Send (sUSDT, property 31) enforces legacy P2PKH/P2SH", () => {
  assert.equal(SIGNET_ASSET_PROPERTY_MAP.sUSDT, 31);
  const legacyRecip = "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn";
  const legacyChange = "n1ZCYg9YXtB5XCZazLxSmPDa8iwJRZHhGx";
  const approved = {
    status: "user-confirmed-draft",
    draft_digest: "ab".repeat(32),
    checkout: {
      kind: "draft_pay",
      net: "signet",
      asset: "sUSDT",
      amt: "250000000",
      recipient: legacyRecip,
    },
  };
  const utxos = [
    { txid: "33".repeat(32), vout: 1, value_sats: 50_000, script_pubkey: "76a914" + "44".repeat(20) + "88ac" },
  ];
  const mockWasm = makeMockSignetWasm();
  const opts = { handle: 3, utxos, changeAddress: legacyChange, feeRateSatVb: 1 };
  const reviewed = reviewSignetCheckoutSign(approved, opts, { wasm: mockWasm });
  assert.equal(reviewed.ok, true);
  assert.equal(reviewed.params.kind, "omni-simple-send");
  assert.equal(reviewed.params.property_id, 31);
  assert.equal(reviewed.params.amount, 250000000);

  const signed = executeSignetCheckoutSign(approved, opts, reviewed.review_digest, { wasm: mockWasm });
  assert.equal(signed.ok, true);
  assert.equal(mockWasm.signCalls.length, 1);

  // Witness recipient and witness change MUST fail closed for Omni Simple Send
  assert.match(
    buildSignetSendFromApprovedCheckout(
      { ...approved, checkout: { ...approved.checkout, recipient: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx" } },
      opts
    ).error,
    /witness Recipient/i
  );
  assert.match(
    buildSignetSendFromApprovedCheckout(approved, {
      ...opts,
      changeAddress: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
    }).error,
    /witness Change/i
  );
});

test("Signet experimental signing fails closed on mainnet, unapproved, escrow, Exodus, retired prefixes, TOCTOU mutation, and outdated WASM", () => {
  const legacyRecip = "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn";
  const legacyChange = "n1ZCYg9YXtB5XCZazLxSmPDa8iwJRZHhGx";
  const utxos = [
    { txid: "55".repeat(32), vout: 0, value_sats: 100_000, script_pubkey: "0014" + "66".repeat(20) },
  ];
  const approved = {
    status: "user-confirmed-draft",
    draft_digest: "de".repeat(32),
    checkout: {
      kind: "draft_pay",
      net: "signet",
      asset: "BTC",
      amt: "10000",
      recipient: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
    },
  };
  const opts = { handle: 1, utxos, changeAddress: legacyChange, feeRateSatVb: 1 };
  const mockWasm = makeMockSignetWasm();

  // Mainnet checkout / mainnet change refused
  assert.match(
    buildSignetSendFromApprovedCheckout(
      { ...approved, checkout: { ...approved.checkout, net: "mainnet" } },
      opts
    ).error,
    /refuses mainnet/i
  );
  assert.match(
    buildSignetSendFromApprovedCheckout(approved, { ...opts, changeAddress: MAINNET_ADDR }).error,
    /mainnet address/i
  );

  // Unapproved record refused
  assert.match(
    buildSignetSendFromApprovedCheckout({ ...approved, status: "pending" }, opts).error,
    /user-confirmed/i
  );

  // Escrow refused
  assert.match(
    buildSignetSendFromApprovedCheckout(
      { ...approved, checkout: { ...approved.checkout, kind: "escrow" } },
      opts
    ).error,
    /multi-party escrow/i
  );

  // Exodus & retired prefixes refused
  assert.match(
    buildSignetSendFromApprovedCheckout(
      { ...approved, checkout: { ...approved.checkout, recipient: TESTNET_EXODUS_ADDRESS } },
      opts
    ).error,
    /Exodus/i
  );
  assert.match(
    buildSignetSendFromApprovedCheckout(approved, { ...opts, changeAddress: MAINNET_EXODUS_ADDRESS }).error,
    /Exodus/i
  );
  for (const prefix of ["mscp1", "tmscp1", "smscp1", "rmscp1", "mscq1", "mscpool1"]) {
    assert.match(
      buildSignetSendFromApprovedCheckout(
        { ...approved, checkout: { ...approved.checkout, recipient: `${prefix}qqqqqqqqqqqqqqqqqqqq` } },
        opts
      ).error,
      /retired prefix/i
    );
  }

  // TOCTOU mutation between review and sign (feeRate, UTXO, changeAddress)
  const reviewed = reviewSignetCheckoutSign(approved, opts, { wasm: mockWasm });
  assert.equal(reviewed.ok, true);
  assert.match(
    executeSignetCheckoutSign(approved, { ...opts, feeRateSatVb: 2 }, reviewed.review_digest, { wasm: mockWasm }).error,
    /TOCTOU refused/i
  );
  assert.match(
    executeSignetCheckoutSign(
      approved,
      { ...opts, utxos: [{ ...utxos[0], value_sats: 99_999 }] },
      reviewed.review_digest,
      { wasm: mockWasm }
    ).error,
    /TOCTOU refused/i
  );
  assert.match(
    executeSignetCheckoutSign(
      approved,
      { ...opts, changeAddress: legacyRecip },
      reviewed.review_digest,
      { wasm: mockWasm }
    ).error,
    /TOCTOU refused/i
  );
  assert.equal(mockWasm.signCalls.length, 0);

  // Outdated WASM without wasm_signet_* exports fails closed
  const oldWasm = { e: {} };
  assert.match(requireSignetSendSupport(oldWasm), /missing Signet send exports/i);
  assert.match(
    reviewSignetCheckoutSign(approved, opts, { wasm: oldWasm }).error,
    /missing Signet send exports/i
  );
  assert.match(
    executeSignetCheckoutSign(approved, opts, reviewed.review_digest, { wasm: oldWasm }).error,
    /missing Signet send exports/i
  );
});

test("attack: replayed subscription mandate (same origin, cross origin, reused mandateId, forged pending) is refused fail-closed", async () => {
  const mem = makeMemoryStorage();
  const originA = "https://subs-a.merchant.example";
  const originB = "https://subs-b.merchant.example";
  const mandate = {
    version: 1,
    mandateId: "44".repeat(32),
    merchantPubkey: VALID_PK,
    recipient: MAINNET_UNIFIED_ADDR,
    network: "mainnet",
    propertyId: 31,
    asset: "USD",
    maxPerPeriodAtomic: "500",
    maxLifetimeAtomic: "6000",
    periodSeconds: 2_592_000,
    maxRenewals: 12,
    merchantLabel: "Replay Test Merchant",
    protocolFeeBps: 0,
  };

  // 1. Queue & approve mandate M from origin A -> succeeds and records in STORAGE_CONSUMED_MANDATES.
  const q1 = await handleDappRequest(
    originA,
    "mastercoin_requestSubscriptionMandate",
    { mandate },
    bgDeps(mem, NOW_MS)
  );
  assert.match(q1.error, /pending user approval/i);
  const pending1 = mem.raw[STORAGE_PENDING_MANDATE][originA];
  assert.ok(pending1);

  const ok = await approvePendingSubscriptionMandate(
    originA,
    pending1.request_id,
    pending1.mandate_digest,
    { storageApi: mem, isUnlocked: true, now: () => NOW_MS + 1000 }
  );
  assert.equal(ok.ok, true);
  assert.ok(mem.raw[STORAGE_CONSUMED_MANDATES][pending1.mandate_digest]);
  assert.equal(mem.raw[STORAGE_PENDING_MANDATE][originA], undefined);

  // 2. Re-present exact same mandate M from origin A -> refused, pending stays empty.
  const replaySame = await handleDappRequest(
    originA,
    "mastercoin_requestSubscriptionMandate",
    { mandate },
    bgDeps(mem, NOW_MS + 2000)
  );
  assert.equal(replaySame.ok, false);
  assert.match(replaySame.error, /replay/i);
  assert.equal(Object.keys(mem.raw[STORAGE_PENDING_MANDATE] || {}).length, 0);

  // 3. Cross-origin replay from origin B -> refused.
  const replayCross = await handleDappRequest(
    originB,
    "mastercoin_requestSubscriptionMandate",
    { mandate },
    bgDeps(mem, NOW_MS + 2000)
  );
  assert.equal(replayCross.ok, false);
  assert.match(replayCross.error, /replay/i);
  assert.equal(mem.raw[STORAGE_PENDING_MANDATE][originB], undefined);

  // 4. Modified parameters reusing same mandateId -> refused.
  const replaySameId = await handleDappRequest(
    originA,
    "mastercoin_requestSubscriptionMandate",
    { mandate: { ...mandate, maxPerPeriodAtomic: "99999", maxLifetimeAtomic: "999999" } },
    bgDeps(mem, NOW_MS + 2000)
  );
  assert.equal(replaySameId.ok, false);
  assert.match(replaySameId.error, /replay/i);

  // 5. Forged pending entry injected directly into STORAGE_PENDING_MANDATE -> approvePending refuses and deletes it.
  mem.raw[STORAGE_PENDING_MANDATE] = {
    [originA]: {
      origin: originA,
      request_id: "aa".repeat(16),
      mandate_digest: pending1.mandate_digest,
      requestedAt: NOW_MS + 2000,
      mandate: pending1.mandate,
    },
  };
  const forgedApprove = await approvePendingSubscriptionMandate(
    originA,
    "aa".repeat(16),
    pending1.mandate_digest,
    { storageApi: mem, isUnlocked: true, now: () => NOW_MS + 2500 }
  );
  assert.equal(forgedApprove.ok, false);
  assert.match(forgedApprove.error, /replay/i);
  assert.equal(mem.raw[STORAGE_PENDING_MANDATE][originA], undefined);
});
