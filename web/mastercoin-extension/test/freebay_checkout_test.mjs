import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  SECP256K1_HALF_N,
  SECP256K1_N,
  SECP256K1_P,
  bytesToHex,
  decompressCompressedPubkey,
  hexToBytes,
  sha256,
  verifyEcdsaDer,
} from "../crypto_secp256k1.js";
import {
  ESCROW_TIMEOUT_MAX_BLOCKS,
  ESCROW_TIMEOUT_MIN_BLOCKS,
  MAX_ARBITER_FEE_BPS,
  MAX_EXPIRY_UNIX,
  MAX_I64,
  MAX_URI_LEN,
  computeBuyerProtectionFee,
  computeCheckoutDigest,
  computeCommerceLinkSigningDigest,
  computeCommerceUriChecksum,
  encodeFreebayUri,
  freebayTrustStrip,
  parseCanonicalDecimalInt,
  parseCanonicalHex,
  parseFreebayUri,
  validateFreebayCheckout,
  validateOnionEndpoint,
} from "../uri_parser.js";
import {
  ALLOWED_DAPP_METHODS,
  PENDING_TTL_MS,
  STORAGE_PENDING,
  STORAGE_PENDING_CHECKOUT,
  handleDappRequest,
  updateBadge,
} from "../background.js";
import {
  MAX_APPROVED_CHECKOUTS,
  STORAGE_APPROVED_CHECKOUT,
  STORAGE_TRUSTED_SELLERS,
  approvePendingFreebayCheckout,
  buildFreebayCheckoutViewModel,
  isSellerLocallyTrusted,
  rejectPendingFreebayCheckout,
  renderFreebayPending,
} from "../popup.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const EXT_DIR = path.resolve(__dirname, "..");

// ---------------------------------------------------------------------------
// Test-only RFC 6979 deterministic secp256k1 ECDSA signer matching
// `rust/crates/mastercoin-tx/src/crypto.rs` (`SecretKey::sign_ecdsa_der`)
// byte-for-byte so we generate genuine `CommercePaymentLink::to_uri()` vectors.
// ---------------------------------------------------------------------------

const GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
const GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;

function mod(a, m) {
  const r = a % m;
  return r >= 0n ? r : r + m;
}
function modInv(a, m) {
  let t = 0n, nt = 1n, r = m, nr = mod(a, m);
  while (nr !== 0n) {
    const q = r / nr;
    [t, nt] = [nt, t - q * nt];
    [r, nr] = [nr, r - q * nr];
  }
  return t < 0n ? t + m : t;
}
function ptDouble(pt) {
  if (!pt || pt.y === 0n) return null;
  const P = SECP256K1_P;
  const lam = mod(3n * pt.x * pt.x * modInv(2n * pt.y, P), P);
  const x3 = mod(lam * lam - 2n * pt.x, P);
  const y3 = mod(lam * (pt.x - x3) - pt.y, P);
  return { x: x3, y: y3 };
}
function ptAdd(a, b) {
  if (!a) return b;
  if (!b) return a;
  const P = SECP256K1_P;
  if (a.x === b.x) return a.y === b.y ? ptDouble(a) : null;
  const lam = mod((b.y - a.y) * modInv(b.x - a.x, P), P);
  const x3 = mod(lam * lam - a.x - b.x, P);
  const y3 = mod(lam * (a.x - x3) - a.y, P);
  return { x: x3, y: y3 };
}
function ptMulG(k) {
  let acc = null, cur = { x: GX, y: GY }, s = k;
  while (s > 0n) {
    if (s & 1n) acc = ptAdd(acc, cur);
    cur = ptDouble(cur);
    s >>= 1n;
  }
  return acc;
}
function bigIntToBytes32(n) {
  return hexToBytes(n.toString(16).padStart(64, "0"));
}
function bytesToBigInt(u8) {
  let v = 0n;
  for (const b of u8) v = (v << 8n) | BigInt(b);
  return v;
}
function hmacSha256(key, data) {
  return new Uint8Array(crypto.createHmac("sha256", key).update(data).digest());
}
function encodeDerInt(be32) {
  let start = 0;
  while (start < 31 && be32[start] === 0) start += 1;
  const slice = be32.subarray(start);
  const pad = (slice[0] & 0x80) !== 0 ? 1 : 0;
  const out = new Uint8Array(2 + slice.length + pad);
  out[0] = 0x02;
  out[1] = slice.length + pad;
  if (pad) out[2] = 0x00;
  out.set(slice, 2 + pad);
  return out;
}
function encodeDerSig(rBig, sBig) {
  const dr = encodeDerInt(bigIntToBytes32(rBig));
  const ds = encodeDerInt(bigIntToBytes32(sBig));
  const out = new Uint8Array(2 + dr.length + ds.length);
  out[0] = 0x30;
  out[1] = dr.length + ds.length;
  out.set(dr, 2);
  out.set(ds, 2 + dr.length);
  return out;
}
function pubkeyFromSk(skBytes) {
  const pt = ptMulG(bytesToBigInt(skBytes));
  const out = new Uint8Array(33);
  out[0] = (pt.y & 1n) === 1n ? 0x03 : 0x02;
  out.set(bigIntToBytes32(pt.x), 1);
  return bytesToHex(out);
}
function signRfc6979Der(skBytes, msgHash32, { forceHighS = false } = {}) {
  const d = bytesToBigInt(skBytes);
  const z = bytesToBigInt(msgHash32) % SECP256K1_N;
  const h1 = bigIntToBytes32(z);
  let v = new Uint8Array(32).fill(0x01);
  let kMac = new Uint8Array(32).fill(0x00);

  const concat = (...arrs) => {
    const out = new Uint8Array(arrs.reduce((a, b) => a + b.length, 0));
    let o = 0;
    for (const a of arrs) { out.set(a, o); o += a.length; }
    return out;
  };
  kMac = hmacSha256(kMac, concat(v, new Uint8Array([0x00]), skBytes, h1));
  v = hmacSha256(kMac, v);
  kMac = hmacSha256(kMac, concat(v, new Uint8Array([0x01]), skBytes, h1));
  v = hmacSha256(kMac, v);

  for (;;) {
    v = hmacSha256(kMac, v);
    const k = bytesToBigInt(v);
    if (k > 0n && k < SECP256K1_N) {
      const rPt = ptMulG(k);
      const r = rPt.x % SECP256K1_N;
      if (r !== 0n) {
        let s = mod(modInv(k, SECP256K1_N) * (z + r * d), SECP256K1_N);
        if (s !== 0n) {
          if (forceHighS) {
            if (s <= SECP256K1_HALF_N) s = SECP256K1_N - s;
          } else if (s > SECP256K1_HALF_N) {
            s = SECP256K1_N - s;
          }
          return bytesToHex(encodeDerSig(r, s));
        }
      }
    }
    kMac = hmacSha256(kMac, concat(v, new Uint8Array([0x00])));
    v = hmacSha256(kMac, v);
  }
}

function makeSignedLink(skBytes, fields, signOpts = {}) {
  const pk = fields.pk || pubkeyFromSk(skBytes);
  const draft = {
    scheme: "mastercoin",
    kind: fields.kind || "pay",
    pk,
    asset: fields.asset ?? "sUSDT",
    amt: fields.amt ?? "250000000",
    net: fields.net ?? "mainnet",
    rails: fields.rails ?? ["btc-ln", "arb-usdc", "xmr"],
    exp: fields.exp ?? 1_800_000_000,
    onion: fields.onion !== undefined ? fields.onion : `${"m".repeat(56)}.onion:18900`,
    memo: fields.memo !== undefined ? fields.memo : bytesToHex(sha256(new TextEncoder().encode("order-#42-hardware-wallet"))),
    adaptor_point: fields.adaptor_point ?? null,
    ...(fields.kind === "escrow"
      ? {
          arb: fields.arb,
          to: fields.to ?? 144,
          fee: fields.fee ?? 100,
        }
      : {}),
  };
  const digest = computeCommerceLinkSigningDigest(draft);
  const sig = signRfc6979Der(skBytes, digest, signOpts);
  const withSig = { ...draft, sig };
  const uri = encodeFreebayUri(withSig);
  const cs = uri.slice(uri.lastIndexOf("&cs=") + 4);
  return { uri, obj: { ...withSig, cs } };
}

// Keys matching `rust/crates/mastercoin-escrow/tests/commerce_link_e2e.rs`
const SELLER_SK = sha256(new TextEncoder().encode("merchant-seller-sk"));
const ARBITER_SK = sha256(new TextEncoder().encode("wot-trusted-arbiter-sk"));
const OTHER_SK = sha256(new TextEncoder().encode("other-merchant-sk"));
const SELLER_PK = pubkeyFromSk(SELLER_SK);
const ARBITER_PK = pubkeyFromSk(ARBITER_SK);
const OTHER_PK = pubkeyFromSk(OTHER_SK);
const ADAPTOR_PK = pubkeyFromSk(sha256(new TextEncoder().encode("adaptor-secret-t")));
const V3_ONION = `${"m".repeat(56)}.onion:18900`;
const NOW_UNIX = 1_799_000_000;
const NOW_MS = NOW_UNIX * 1000;

const PAY_VEC = makeSignedLink(SELLER_SK, {
  kind: "pay",
  asset: "sUSDT",
  amt: "250000000",
  net: "mainnet",
  rails: ["btc-ln", "arb-usdc", "xmr"],
  exp: 1_800_000_000,
  onion: V3_ONION,
  memo: bytesToHex(sha256(new TextEncoder().encode("order-#42-hardware-wallet"))),
});

const ESCROW_VEC = makeSignedLink(SELLER_SK, {
  kind: "escrow",
  asset: "MSC",
  amt: "1000000000",
  net: "mainnet",
  rails: ["btc-ln", "xmr", "msc-shielded"],
  exp: 1_800_000_000,
  onion: V3_ONION,
  memo: null,
  arb: ARBITER_PK,
  to: 144,
  fee: 100,
});

function makeMemoryStorage(initial = {}) {
  const data = { ...initial };
  return {
    async get(key) { return { [key]: data[key] }; },
    async set(patch) { Object.assign(data, patch); },
    raw: data,
  };
}

function bgDeps(mem, now = NOW_MS, extra = {}) {
  return {
    getStore: async (k, fb) => (await mem.get(k))[k] ?? fb,
    setStore: (obj) => mem.set(obj),
    updateBadge: async () => {},
    now: () => now,
    ...extra,
  };
}

// ---------------------------------------------------------------------------
// 1. Canonical commerce_link.rs wire-format parity & real crypto verification
// ---------------------------------------------------------------------------

test("canonical commerce_link.rs pay & escrow URIs verify checksum, secp256k1 ECDSA sig, and round-trip cleanly", () => {
  assert.equal(MAX_URI_LEN, 2048);
  // Exact golden vectors emitted by `CommercePaymentLink::to_uri()` in
  // `rust/crates/mastercoin-escrow/tests/commerce_link_e2e.rs`:
  const RUST_GOLDEN_PAY_URI =
    "mastercoin://pay?pk=032a05b8843a73607bb3000d298d7195c582a0b3def8c24b0375d9826c0a15e62f&asset=sUSDT&amt=250000000&net=mainnet&rails=btc-ln,arb-usdc,xmr&exp=1800000000&onion=mmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmm.onion:18900&memo=58ddaeffdb26c68d265e47dd07e2b6e34d2d208c813d05f152a796e772387252&sig=304402203cf773e637051ad1a430297282b8d00fe0f3b0130826a954060447badf582afa02201475e4c443fe51fe84f23d77b2836252469c4b41bc60ba7d295f2a95d2670113&cs=aa1bf34a";
  const RUST_GOLDEN_ESCROW_URI =
    "mastercoin://escrow?pk=032a05b8843a73607bb3000d298d7195c582a0b3def8c24b0375d9826c0a15e62f&asset=MSC&amt=1000000000&net=mainnet&rails=btc-ln,xmr,msc-shielded&exp=1800000000&onion=mmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmm.onion:18900&arb=0312e36d0f2edf32ea59031ebe1ce683d88116dfc0523ec21420fd1dc2a7c3a2bc&to=144&fee=100&sig=30440220671184d351c1d0a456ef6e2eecb6447bfabc1d29847771bd3f9be1e2be5ab2d302204564c71538a20c1fcd8884bfb4d9bfeea22f9c0f64ec8bb552d980910c664a56&cs=f94c323d";
  assert.equal(PAY_VEC.uri, RUST_GOLDEN_PAY_URI);
  assert.equal(ESCROW_VEC.uri, RUST_GOLDEN_ESCROW_URI);
  assert.ok(PAY_VEC.uri.startsWith("mastercoin://pay?pk="));
  assert.ok(ESCROW_VEC.uri.startsWith("mastercoin://escrow?pk="));

  // Verify exact Rust `commerce_link_e2e.rs` deterministic pubkeys & checksum format
  assert.equal(SELLER_PK.length, 66);
  assert.equal(ARBITER_PK.length, 66);
  assert.ok(SELLER_PK.startsWith("02") || SELLER_PK.startsWith("03"));
  assert.notEqual(SELLER_PK, ARBITER_PK);

  const parsedPay = parseFreebayUri(PAY_VEC.uri, { nowUnix: NOW_UNIX });
  assert.equal(parsedPay.kind, "pay");
  assert.equal(parsedPay.scheme, "mastercoin");
  assert.equal(parsedPay.pk, SELLER_PK);
  assert.equal(parsedPay.asset, "sUSDT");
  assert.equal(parsedPay.amt, "250000000");
  assert.equal(parsedPay.net, "mainnet");
  assert.deepEqual(parsedPay.rails, ["btc-ln", "arb-usdc", "xmr"]);
  assert.equal(parsedPay.exp, 1_800_000_000);
  assert.equal(parsedPay.onion, V3_ONION);
  assert.equal(parsedPay.arb, undefined);
  assert.equal(parsedPay.to, undefined);
  assert.equal(parsedPay.fee, undefined);
  assert.equal(parsedPay.trusted, undefined);

  // Finding 1: Parsed object MUST cleanly round-trip through validateFreebayCheckout & buildFreebayCheckoutViewModel
  const rtPay = validateFreebayCheckout(parsedPay, { nowUnix: NOW_UNIX });
  assert.equal(rtPay.ok, true, rtPay.error);
  assert.deepEqual(rtPay.value, parsedPay);
  const vmPay = buildFreebayCheckoutViewModel(parsedPay, { nowUnix: NOW_UNIX });
  assert.equal(vmPay.ok, true, vmPay.error);
  assert.equal(vmPay.value.onion, V3_ONION);
  assert.notEqual(vmPay.value.onion, "[object Object]");

  const parsedEscrow = parseFreebayUri(ESCROW_VEC.uri, { nowUnix: NOW_UNIX });
  assert.equal(parsedEscrow.kind, "escrow");
  assert.equal(parsedEscrow.arb, ARBITER_PK);
  assert.equal(parsedEscrow.to, 144);
  assert.equal(parsedEscrow.fee, 100);
  const rtEscrow = validateFreebayCheckout(parsedEscrow, { nowUnix: NOW_UNIX });
  assert.equal(rtEscrow.ok, true, rtEscrow.error);
  assert.deepEqual(rtEscrow.value, parsedEscrow);

  // Exact inclusive bounds: to=6, to=100800, fee=0, fee=1000, exp=4102444800, max protectable amt
  const boundMin = makeSignedLink(SELLER_SK, {
    kind: "escrow",
    asset: "MSC",
    amt: "1",
    net: "signet",
    rails: ["xmr"],
    exp: NOW_UNIX,
    onion: null,
    memo: null,
    arb: ARBITER_PK,
    to: ESCROW_TIMEOUT_MIN_BLOCKS,
    fee: 0,
  });
  assert.equal(parseFreebayUri(boundMin.uri, { nowUnix: NOW_UNIX }).to, 6);
  assert.equal(parseFreebayUri(boundMin.uri, { nowUnix: NOW_UNIX }).fee, 0);

  const maxProtectableAmt = "9177484613785846575"; // amt + floor(amt*50/10000) == MAX_I64
  const boundMax = makeSignedLink(SELLER_SK, {
    kind: "escrow",
    asset: "MSC",
    amt: maxProtectableAmt,
    net: "regtest",
    rails: ["btc-ln"],
    exp: Number(MAX_EXPIRY_UNIX),
    onion: null,
    memo: null,
    arb: ARBITER_PK,
    to: ESCROW_TIMEOUT_MAX_BLOCKS,
    fee: MAX_ARBITER_FEE_BPS,
  });
  const parsedMax = parseFreebayUri(boundMax.uri, { nowUnix: NOW_UNIX });
  assert.equal(parsedMax.amt, maxProtectableAmt);
  assert.equal(parsedMax.to, 100800);
  assert.equal(parsedMax.fee, 1000);
  assert.equal(parsedMax.exp, 4102444800);
});

test("cryptographic tamper, expired link, high-S, wrong key, self-arbitration, v2 onion, and bounds are rejected fail-closed", () => {
  // 1. Expired link (nowUnix = exp + 1)
  assert.throws(() => parseFreebayUri(PAY_VEC.uri, { nowUnix: 1_800_000_001 }), /expired/i);

  // 2. Expiry > 4102444800
  const futureExpBody = PAY_VEC.uri
    .slice(0, PAY_VEC.uri.lastIndexOf("&cs="))
    .replace("exp=1800000000", "exp=4102444801");
  const futureExpUri = `${futureExpBody}&cs=${computeCommerceUriChecksum(futureExpBody)}`;
  assert.throws(() => parseFreebayUri(futureExpUri, { nowUnix: NOW_UNIX }), /out of range/i);

  // 3. Tampered amount breaks checksum
  const tamperedAmt = PAY_VEC.uri.replace("amt=250000000", "amt=999000000");
  assert.throws(() => parseFreebayUri(tamperedAmt, { nowUnix: NOW_UNIX }), /checksum mismatch/i);

  // 4. Forged signature with RECOMPUTED valid checksum MUST still fail ECDSA verification!
  const forgedBody = PAY_VEC.uri
    .slice(0, PAY_VEC.uri.lastIndexOf("&cs="))
    .replace("amt=250000000", "amt=999000000");
  const forgedWithValidCs = `${forgedBody}&cs=${computeCommerceUriChecksum(forgedBody)}`;
  assert.throws(() => parseFreebayUri(forgedWithValidCs, { nowUnix: NOW_UNIX }), /ECDSA signature invalid/i);

  // 5. Wrong signing key (signed by OTHER_SK while claiming pk=SELLER_PK)
  const wrongKey = makeSignedLink(OTHER_SK, {
    kind: "pay",
    pk: SELLER_PK,
    amt: "1000",
    exp: 1_800_000_000,
    onion: null,
    memo: null,
  });
  assert.throws(() => parseFreebayUri(wrongKey.uri, { nowUnix: NOW_UNIX }), /ECDSA signature invalid/i);

  // 6. BIP-62 high-S malleable signature rejected even with valid checksum!
  const highS = makeSignedLink(
    SELLER_SK,
    { kind: "pay", amt: "1000", exp: 1_800_000_000, onion: null, memo: null },
    { forceHighS: true }
  );
  assert.throws(() => parseFreebayUri(highS.uri, { nowUnix: NOW_UNIX }), /ECDSA signature invalid/i);

  // 7. Off-curve pubkey rejected (x = 5 is not a quadratic residue for x^3 + 7 mod p? Check or test several)
  let offCurveHex = null;
  for (let i = 1; i < 64; i += 1) {
    const candidate = `02${i.toString(16).padStart(64, "0")}`;
    try {
      decompressCompressedPubkey(hexToBytes(candidate));
    } catch {
      offCurveHex = candidate;
      break;
    }
  }
  assert.ok(offCurveHex, "found off-curve compressed pubkey candidate");
  const offCurveBody = PAY_VEC.uri
    .slice(0, PAY_VEC.uri.lastIndexOf("&cs="))
    .replace(`pk=${SELLER_PK}`, `pk=${offCurveHex}`);
  const offCurveUri = `${offCurveBody}&cs=${computeCommerceUriChecksum(offCurveBody)}`;
  assert.throws(() => parseFreebayUri(offCurveUri, { nowUnix: NOW_UNIX }), /not a valid point/i);
  assert.equal(
    validateFreebayCheckout({ ...PAY_VEC.obj, adaptor_point: offCurveHex }, { nowUnix: NOW_UNIX }).ok,
    false
  );

  // 8. Self-arbitration (arb === pk) rejected on both URI and object form
  const selfArb = makeSignedLink(SELLER_SK, {
    kind: "escrow",
    asset: "MSC",
    amt: "1000",
    net: "mainnet",
    rails: ["xmr"],
    exp: 1_800_000_000,
    onion: null,
    memo: null,
    arb: SELLER_PK,
    to: 144,
    fee: 100,
  });
  assert.throws(() => parseFreebayUri(selfArb.uri, { nowUnix: NOW_UNIX }), /self-arbitration/i);
  assert.equal(validateFreebayCheckout(selfArb.obj, { nowUnix: NOW_UNIX }).ok, false);

  // 9. Tor v2 (16-char) and portless .onion rejected; only 56-char Tor v3 .onion:port accepted
  assert.throws(() => validateOnionEndpoint("abcdefghijklmnop.onion:9150"), /56-char/);
  assert.throws(() => validateOnionEndpoint("abcdefghijklmnop.onion"), /port/);
  assert.throws(() => validateOnionEndpoint(`${"a".repeat(56)}.onion`), /port/);
  assert.throws(() => validateOnionEndpoint(`${"a".repeat(56)}.onion:0`), /out of range/);
  assert.throws(() => validateOnionEndpoint(`${"a".repeat(56)}.onion:65536`), /out of range/);
  assert.throws(() => validateOnionEndpoint(`${"a".repeat(56)}.onion:09150`), /canonical/);
  assert.throws(() => validateOnionEndpoint("93.184.216.34:18900"), /\.onion/);
  assert.deepEqual(validateOnionEndpoint(V3_ONION), {
    host: `${"m".repeat(56)}.onion`,
    port: 18900,
    canonical: V3_ONION,
  });

  // 10. Escrow fee > 1000 bps and timeout_blocks outside 6..=100800 rejected
  for (const [to, fee] of [
    [5, 100],
    [100801, 100],
    [144, 1001],
  ]) {
    const badEsc = makeSignedLink(SELLER_SK, {
      kind: "escrow",
      asset: "MSC",
      amt: "1000",
      net: "mainnet",
      rails: ["xmr"],
      exp: 1_800_000_000,
      onion: null,
      memo: null,
      arb: ARBITER_PK,
      to,
      fee,
    });
    assert.throws(() => parseFreebayUri(badEsc.uri, { nowUnix: NOW_UNIX }));
    assert.equal(validateFreebayCheckout(badEsc.obj, { nowUnix: NOW_UNIX }).ok, false);
  }

  // 11. amount + protectionFee > MAX_I64 rejected (even when amt <= MAX_I64)
  const overflowAmt = makeSignedLink(SELLER_SK, {
    kind: "pay",
    amt: "9177484613785846576", // + protection fee exceeds MAX_I64 by 1
    exp: 1_800_000_000,
    onion: null,
    memo: null,
  });
  assert.throws(() => parseFreebayUri(overflowAmt.uri, { nowUnix: NOW_UNIX }), /MAX_I64/);
  assert.throws(() => computeBuyerProtectionFee(MAX_I64), /MAX_I64/);

  // 12. Out-of-order params, duplicate params, unknown params, cross-kind params on pay URI
  const withoutCs = PAY_VEC.uri.slice(0, PAY_VEC.uri.lastIndexOf("&cs="));
  const reordered = withoutCs.replace("asset=sUSDT&amt=250000000", "amt=250000000&asset=sUSDT");
  assert.throws(
    () => parseFreebayUri(`${reordered}&cs=${computeCommerceUriChecksum(reordered)}`, { nowUnix: NOW_UNIX }),
    /canonical order/i
  );
  const crossKindBody = withoutCs.replace("&sig=", `&arb=${ARBITER_PK}&to=144&fee=100&sig=`);
  assert.throws(
    () => parseFreebayUri(`${crossKindBody}&cs=${computeCommerceUriChecksum(crossKindBody)}`, { nowUnix: NOW_UNIX }),
    /not allowed on a mastercoin:\/\/pay/i
  );

  // Helpers
  assert.throws(() => parseCanonicalDecimalInt("01", "x"), /canonical/);
  assert.throws(() => parseCanonicalHex("AB", "x"), /lowercase hex/);
});

// ---------------------------------------------------------------------------
// 2. Finding 6 & 7: Object-form smuggling, cross-kind, aliases, never throws
// ---------------------------------------------------------------------------

test("validateFreebayCheckout never throws on malformed strings and blocks smuggling, cross-kind, aliases, and trusted spoofing", () => {
  // Finding 7: Malformed URI strings ALWAYS return { ok: false, error }, never throw!
  for (const malformed of [
    "",
    "not-a-uri",
    "https://evil.example/pay",
    "mastercoin://pay?",
    "mastercoin://pay?pk=zz&cs=00000000",
    "mastercoin://pay?pk=02\x00bad",
    "x".repeat(MAX_URI_LEN + 10),
    null,
    undefined,
    42,
    [],
    new Map(),
  ]) {
    const res = validateFreebayCheckout(malformed, { nowUnix: NOW_UNIX });
    assert.equal(res.ok, false);
    assert.equal(typeof res.error, "string");
    assert.ok(res.error.length > 0);
  }

  // Finding 3: `trusted: true` spoofing MUST be rejected in object form & URI form
  const spoofObj = { ...PAY_VEC.obj, trusted: true };
  const spoofRes = validateFreebayCheckout(spoofObj, { nowUnix: NOW_UNIX });
  assert.equal(spoofRes.ok, false);
  assert.match(spoofRes.error, /trusted/);

  // Finding 6: Object-form parameter smuggling (& and = inside values) rejected directly
  assert.equal(
    validateFreebayCheckout({ ...PAY_VEC.obj, asset: "sUSDT&amt=1" }, { nowUnix: NOW_UNIX }).ok,
    false
  );
  assert.equal(
    validateFreebayCheckout({ ...PAY_VEC.obj, onion: `${V3_ONION}&amt=1` }, { nowUnix: NOW_UNIX }).ok,
    false
  );
  assert.equal(
    validateFreebayCheckout({ ...PAY_VEC.obj, rails: ["btc-ln,xmr&amt=1"] }, { nowUnix: NOW_UNIX }).ok,
    false
  );

  // Finding 6: Cross-kind fields on `pay` rejected (even if null!)
  for (const badField of [
    { arb: ARBITER_PK },
    { arb: null },
    { arbiter_pubkey: ARBITER_PK },
    { to: 144 },
    { timeout_blocks: null },
    { fee: 100 },
    { arbiter_fee_bps: 0 },
  ]) {
    const r = validateFreebayCheckout({ ...PAY_VEC.obj, ...badField }, { nowUnix: NOW_UNIX });
    assert.equal(r.ok, false, `pay with ${JSON.stringify(badField)} must be rejected`);
    assert.match(r.error, /Escrow-only field/);
  }

  // Finding 6: Conflicting / duplicate alias fields rejected fail-closed
  assert.equal(
    validateFreebayCheckout({ ...PAY_VEC.obj, seller_pubkey: SELLER_PK }, { nowUnix: NOW_UNIX }).ok,
    false
  );
  assert.equal(
    validateFreebayCheckout({ ...PAY_VEC.obj, amount_atomic: "250000000" }, { nowUnix: NOW_UNIX }).ok,
    false
  );
  assert.equal(
    validateFreebayCheckout({ ...ESCROW_VEC.obj, timeout_blocks: 144 }, { nowUnix: NOW_UNIX }).ok,
    false
  );

  // URI wrapper rejects extra fields
  assert.equal(validateFreebayCheckout({ uri: PAY_VEC.uri, extra: 1 }, { nowUnix: NOW_UNIX }).ok, false);
  assert.equal(validateFreebayCheckout({ uri: PAY_VEC.uri, trusted: true }, { nowUnix: NOW_UNIX }).ok, false);
  assert.equal(validateFreebayCheckout({ uri: PAY_VEC.uri }, { nowUnix: NOW_UNIX }).ok, true);

  // Object form with Rust-style aliases (no duplicates) works cleanly
  const aliasObj = {
    kind: "escrow",
    seller_pubkey: ESCROW_VEC.obj.pk,
    settle_asset: ESCROW_VEC.obj.asset,
    amount_atomic: ESCROW_VEC.obj.amt,
    network: ESCROW_VEC.obj.net,
    accepted_rails: ESCROW_VEC.obj.rails,
    expires_at_unix: ESCROW_VEC.obj.exp,
    private_onion: ESCROW_VEC.obj.onion,
    arbiter_pubkey: ESCROW_VEC.obj.arb,
    timeout_blocks: ESCROW_VEC.obj.to,
    arbiter_fee_bps: ESCROW_VEC.obj.fee,
    signature: ESCROW_VEC.obj.sig,
    checksum: ESCROW_VEC.obj.cs,
    adaptor_point: ADAPTOR_PK,
  };
  const aliasRes = validateFreebayCheckout(aliasObj, { nowUnix: NOW_UNIX });
  assert.equal(aliasRes.ok, true, aliasRes.error);
  assert.equal(aliasRes.value.adaptor_point, ADAPTOR_PK);
});

// ---------------------------------------------------------------------------
// 3. Trust Strip graduation & WoT-only local trust derivation (Finding 3)
// ---------------------------------------------------------------------------

test("Trust Strip derives trust solely from local extension WoT store and conserves +0.5% BigInt fee", () => {
  const smallPay = makeSignedLink(SELLER_SK, {
    kind: "pay",
    amt: "1000",
    exp: 1_800_000_000,
    onion: null,
    memo: null,
  });

  // Unknown seller -> Buyer Protection mode
  const vmUnknown = buildFreebayCheckoutViewModel(smallPay.uri, { nowUnix: NOW_UNIX });
  assert.equal(vmUnknown.ok, true);
  assert.equal(vmUnknown.value.trusted_local, false);
  assert.equal(vmUnknown.value.trust_label, "Add Buyer Protection · +0.5% · 7d Auto-Refund");
  assert.equal(vmUnknown.value.trust.fee_bps, 50);

  // Locally trusted seller in WoT store -> Pay Direct 0% Fee (low-ticket)
  const wotStore = new Set([SELLER_PK]);
  const vmTrusted = buildFreebayCheckoutViewModel(smallPay.uri, {
    trustedSellers: wotStore,
    nowUnix: NOW_UNIX,
  });
  assert.equal(vmTrusted.ok, true);
  assert.equal(vmTrusted.value.trusted_local, true);
  assert.equal(vmTrusted.value.trust_label, "Pay Direct · 0% Fee");
  assert.equal(vmTrusted.value.trust.fee_bps, 0);
  assert.equal(vmTrusted.value.trust.fee_atomic, "0");

  // High-ticket graduates even locally trusted seller out of direct mode
  const highPay = makeSignedLink(SELLER_SK, {
    kind: "pay",
    amt: "100000000000", // HIGH_TICKET_ATOMIC
    exp: 1_800_000_000,
    onion: null,
    memo: null,
    adaptor_point: ADAPTOR_PK,
  });
  const vmHigh = buildFreebayCheckoutViewModel(highPay.obj, {
    trustedSellers: wotStore,
    nowUnix: NOW_UNIX,
  });
  assert.equal(vmHigh.ok, true);
  assert.equal(vmHigh.value.trust.high_ticket, true);
  assert.equal(vmHigh.value.trust_label, "Add Buyer Protection · +0.5% · 7d Auto-Refund");
  assert.equal(vmHigh.value.adaptor_badge, "0%-Escrow Atomic Digital Adaptor T = t·G");
  assert.equal(vmHigh.value.gas_label, "Pay in Anything · $0.00 BTC Sponsored Gas");
  assert.equal(vmHigh.value.undo_label, "Pending · Final in 45 min");

  // Conservation across valid i64 protectable range
  for (const amt of [1n, 199n, 200n, 201n, 500000000n, 9177484613785846575n]) {
    const fee = computeBuyerProtectionFee(amt);
    assert.equal(fee, (amt * 50n) / 10000n);
    assert.ok(amt + fee <= MAX_I64);
    assert.equal(amt + fee - fee, amt);
  }
  assert.equal(computeBuyerProtectionFee(1000000n), 5000n);
  assert.equal(isSellerLocallyTrusted(SELLER_PK, [SELLER_PK]), true);
  assert.equal(isSellerLocallyTrusted(SELLER_PK, { [SELLER_PK]: true }), true);
  assert.equal(isSellerLocallyTrusted(SELLER_PK, null), false);
});

// ---------------------------------------------------------------------------
// 4. E2E TOCTOU protection: handleDappRequest -> VM -> approvePendingFreebayCheckout
// ---------------------------------------------------------------------------

test("E2E handleDappRequest -> buildFreebayCheckoutViewModel -> approvePendingFreebayCheckout enforces TOCTOU, unlock, TTL, and no silent overwrite", async () => {
  assert.ok(ALLOWED_DAPP_METHODS.has("mastercoin_requestFreebayCheckout"));
  const mem = makeMemoryStorage();
  const origin = "https://freebay.example";

  // Spoofed `trusted: true` via dApp request rejected before queuing
  const spoofReq = await handleDappRequest(
    origin,
    "mastercoin_requestFreebayCheckout",
    { checkout: { ...PAY_VEC.obj, trusted: true } },
    bgDeps(mem, NOW_MS)
  );
  assert.equal(spoofReq.ok, false);
  assert.match(spoofReq.error, /Invalid Freebay checkout/);
  assert.equal(mem.raw[STORAGE_PENDING_CHECKOUT], undefined);

  // Insecure origin rejected
  const badOrigin = await handleDappRequest(
    "http://evil.example",
    "mastercoin_requestFreebayCheckout",
    { checkout: PAY_VEC.uri },
    bgDeps(mem, NOW_MS)
  );
  assert.equal(badOrigin.ok, false);
  assert.equal(mem.raw[STORAGE_PENDING_CHECKOUT], undefined);

  // Queue valid checkout -> pending entry has request_id + checkout_digest
  const q1 = await handleDappRequest(
    origin,
    "mastercoin_requestFreebayCheckout",
    { checkout: PAY_VEC.uri },
    bgDeps(mem, NOW_MS)
  );
  assert.equal(q1.ok, false);
  assert.match(q1.error, /pending user approval/);
  assert.match(q1.error, /nothing was signed/);

  const entry1 = mem.raw[STORAGE_PENDING_CHECKOUT][origin];
  assert.ok(entry1);
  assert.match(entry1.request_id, /^[0-9a-f]{32}$/);
  assert.match(entry1.checkout_digest, /^[0-9a-f]{64}$/);
  assert.equal(entry1.checkout_digest, computeCheckoutDigest(entry1.checkout));

  // Finding 2: Silent overwrite of active unexpired pending checkout MUST be rejected!
  const q2 = await handleDappRequest(
    origin,
    "mastercoin_requestFreebayCheckout",
    { checkout: ESCROW_VEC.uri },
    bgDeps(mem, NOW_MS + 5_000)
  );
  assert.equal(q2.ok, false);
  assert.match(q2.error, /active pending Freebay checkout already exists/i);
  assert.equal(mem.raw[STORAGE_PENDING_CHECKOUT][origin].request_id, entry1.request_id);
  assert.equal(mem.raw[STORAGE_PENDING_CHECKOUT][origin].checkout_digest, entry1.checkout_digest);

  // Popup builds view model directly from stored pending checkout (Finding 1 round-trip!)
  const vm = buildFreebayCheckoutViewModel(entry1.checkout, { nowUnix: NOW_UNIX });
  assert.equal(vm.ok, true);
  assert.equal(vm.value.checkout_digest, entry1.checkout_digest);

  // (a) Locked wallet MUST fail closed
  const lockedRes = await approvePendingFreebayCheckout(
    origin,
    entry1.request_id,
    entry1.checkout_digest,
    { buyerProtection: true, selectedRail: "xmr", undoWindow: true },
    { storageApi: mem, isUnlocked: false, now: () => NOW_MS + 1_000 }
  );
  assert.equal(lockedRes.ok, false);
  assert.match(lockedRes.error, /Unlock your vault/i);
  assert.ok(mem.raw[STORAGE_PENDING_CHECKOUT][origin]);

  // (b) Wrong origin MUST fail closed
  const wrongOrig = await approvePendingFreebayCheckout(
    "https://other.example",
    entry1.request_id,
    entry1.checkout_digest,
    {},
    { storageApi: mem, isUnlocked: true, now: () => NOW_MS + 1_000 }
  );
  assert.equal(wrongOrig.ok, false);

  // (c) Wrong request_id or tampered expectedDigest (TOCTOU) MUST fail closed
  const wrongRid = await approvePendingFreebayCheckout(
    origin,
    "0".repeat(32),
    entry1.checkout_digest,
    {},
    { storageApi: mem, isUnlocked: true, now: () => NOW_MS + 1_000 }
  );
  assert.equal(wrongRid.ok, false);
  assert.match(wrongRid.error, /request_id mismatch/i);

  const wrongDigest = await approvePendingFreebayCheckout(
    origin,
    entry1.request_id,
    "f".repeat(64),
    {},
    { storageApi: mem, isUnlocked: true, now: () => NOW_MS + 1_000 }
  );
  assert.equal(wrongDigest.ok, false);
  assert.match(wrongDigest.error, /digest mismatch/i);

  // (d) Unsupported rail in userOptions MUST fail closed
  const badRail = await approvePendingFreebayCheckout(
    origin,
    entry1.request_id,
    entry1.checkout_digest,
    { selectedRail: "doge" },
    { storageApi: mem, isUnlocked: true, now: () => NOW_MS + 1_000 }
  );
  assert.equal(badRail.ok, false);
  assert.match(badRail.error, /not accepted/i);

  // (e) Expired pending TTL MUST fail closed & evict stale entry
  const memTtl = makeMemoryStorage({
    [STORAGE_PENDING_CHECKOUT]: { [origin]: { ...entry1 } },
  });
  const expiredRes = await approvePendingFreebayCheckout(
    origin,
    entry1.request_id,
    entry1.checkout_digest,
    {},
    { storageApi: memTtl, isUnlocked: true, now: () => NOW_MS + PENDING_TTL_MS + 1 }
  );
  assert.equal(expiredRes.ok, false);
  assert.match(expiredRes.error, /expired/i);
  assert.equal(memTtl.raw[STORAGE_PENDING_CHECKOUT][origin], undefined);

  // (f) Storage tampering between queue and approval caught on re-validation & recomputed digest
  const memTampered = makeMemoryStorage({
    [STORAGE_PENDING_CHECKOUT]: {
      [origin]: {
        ...entry1,
        checkout: { ...entry1.checkout, amt: "999999999" },
      },
    },
  });
  const tamperedApprove = await approvePendingFreebayCheckout(
    origin,
    entry1.request_id,
    entry1.checkout_digest,
    {},
    { storageApi: memTampered, isUnlocked: true, now: () => NOW_MS + 1_000 }
  );
  assert.equal(tamperedApprove.ok, false);
  assert.match(tamperedApprove.error, /failed re-validation/i);

  // (g) Happy path: unlocked + exact request_id + exact digest + valid userOptions
  const ok = await approvePendingFreebayCheckout(
    origin,
    entry1.request_id,
    entry1.checkout_digest,
    { buyerProtection: true, selectedRail: "xmr", undoWindow: true },
    { storageApi: mem, isUnlocked: true, now: () => NOW_MS + 2_000 }
  );
  assert.equal(ok.ok, true, ok.error);
  assert.equal(ok.value.status, "user-confirmed");
  assert.equal(ok.value.request_id, entry1.request_id);
  assert.equal(ok.value.checkout_digest, entry1.checkout_digest);
  assert.equal(ok.value.selected_rail, "xmr");
  assert.equal(ok.value.buyer_protection, true);
  assert.equal(ok.value.protection_fee_atomic, "1250000"); // 0.5% of 250_000_000
  assert.equal(ok.value.total_atomic, "251250000");
  assert.equal(ok.value.undo_window, true);
  assert.equal(ok.value.undo_window_minutes, 45);
  assert.equal(mem.raw[STORAGE_PENDING_CHECKOUT][origin], undefined);

  // Double-approval fails closed
  const dup = await approvePendingFreebayCheckout(
    origin,
    entry1.request_id,
    entry1.checkout_digest,
    {},
    { storageApi: mem, isUnlocked: true, now: () => NOW_MS + 3_000 }
  );
  assert.equal(dup.ok, false);

  // Reject checks request_id binding
  await handleDappRequest(origin, "mastercoin_requestFreebayCheckout", { checkout: ESCROW_VEC.uri }, bgDeps(mem, NOW_MS + 4_000));
  const escEntry = mem.raw[STORAGE_PENDING_CHECKOUT][origin];
  assert.equal(
    (await rejectPendingFreebayCheckout(origin, "0".repeat(32), { storageApi: mem })).ok,
    false
  );
  assert.equal(
    (await rejectPendingFreebayCheckout(origin, escEntry.request_id, { storageApi: mem })).ok,
    true
  );
  assert.deepEqual(mem.raw[STORAGE_PENDING_CHECKOUT], {});
});

test("STORAGE_APPROVED_CHECKOUT enforces MAX_APPROVED_CHECKOUTS cap and prototype-pollution safety", async () => {
  const preApproved = {};
  for (let i = 0; i < MAX_APPROVED_CHECKOUTS; i += 1) {
    preApproved[`https://old-${i}.example`] = { approvedAt: 1000 + i, status: "user-confirmed" };
  }
  const mem = makeMemoryStorage({
    [STORAGE_APPROVED_CHECKOUT]: preApproved,
  });
  const origin = "https://newest.example";
  await handleDappRequest(origin, "mastercoin_requestFreebayCheckout", { checkout: PAY_VEC.uri }, bgDeps(mem, NOW_MS));
  const entry = mem.raw[STORAGE_PENDING_CHECKOUT][origin];
  const res = await approvePendingFreebayCheckout(
    origin,
    entry.request_id,
    entry.checkout_digest,
    {},
    { storageApi: mem, isUnlocked: true, now: () => NOW_MS + 1000 }
  );
  assert.equal(res.ok, true, res.error);
  const keys = Object.keys(mem.raw[STORAGE_APPROVED_CHECKOUT]);
  assert.equal(keys.length, MAX_APPROVED_CHECKOUTS);
  assert.ok(keys.includes(origin));
  assert.ok(!keys.includes("https://old-0.example"), "oldest approved checkout must be pruned");
});

// ---------------------------------------------------------------------------
// 5. Finding 8: Multi-origin popup DOM rendering, no Confirm on !vm.ok, & badge
// ---------------------------------------------------------------------------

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
      this.type = "";
      this.checked = false;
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
  const reg = (tag, id, init = {}) => {
    const el = new FakeElement(tag, id);
    Object.assign(el, init);
    byId.set(id, el);
    return el;
  };
  reg("section", "freebay-section");
  reg("div", "freebay-pending-list");
  reg("span", "freebay-trust-label", { _textContent: "SENTINEL_TRUST" });
  reg("span", "freebay-adaptor-badge", { _textContent: "SENTINEL_ADAPTOR" });
  reg("input", "freebay-protection-toggle", { type: "checkbox", checked: false });
  reg("select", "freebay-rail", { value: "xmr" });
  reg("input", "freebay-undo-toggle", { type: "checkbox", checked: true });
  return {
    getElementById: (id) => byId.get(id) || null,
    createElement: (tag) => new FakeElement(tag),
    byId,
  };
}

test("multi-origin popup renders isolated per-item controls, never clobbers singletons, wires toggles to approve, and hides Confirm on invalid checkouts", async () => {
  const mem = makeMemoryStorage();
  const origin1 = "https://shop-one.example";
  const origin2 = "https://shop-two.example";
  const originBad = "https://tampered.example";

  await handleDappRequest(origin1, "mastercoin_requestFreebayCheckout", { checkout: PAY_VEC.uri }, bgDeps(mem, NOW_MS));
  await handleDappRequest(origin2, "mastercoin_requestFreebayCheckout", { checkout: ESCROW_VEC.uri }, bgDeps(mem, NOW_MS));
  // Inject a corrupted/invalid pending entry under originBad
  mem.raw[STORAGE_PENDING_CHECKOUT][originBad] = {
    origin: originBad,
    request_id: "a".repeat(32),
    checkout_digest: "b".repeat(64),
    requestedAt: NOW_MS,
    checkout: { kind: "pay", pk: "invalid" },
  };
  mem.raw[STORAGE_TRUSTED_SELLERS] = [SELLER_PK];

  const doc = makeMiniDom();
  const approvedCalls = [];
  let refreshed = 0;

  await renderFreebayPending({
    doc,
    storageApi: mem,
    now: () => NOW_MS + 1000,
    isUnlocked: true,
    approve: async (o, rid, dig, uo) => {
      approvedCalls.push({ o, rid, dig, uo });
      return approvePendingFreebayCheckout(o, rid, dig, uo, {
        storageApi: mem,
        isUnlocked: true,
        now: () => NOW_MS + 1000,
      });
    },
    showBanner: () => {},
    refresh: async () => { refreshed += 1; },
  });

  // Shared singletons MUST NOT have been clobbered!
  assert.equal(doc.getElementById("freebay-trust-label").textContent, "SENTINEL_TRUST");
  assert.equal(doc.getElementById("freebay-adaptor-badge").textContent, "SENTINEL_ADAPTOR");
  assert.equal(doc.getElementById("freebay-rail").value, "xmr");

  const list = doc.getElementById("freebay-pending-list");
  assert.equal(list.children.length, 3);

  const row1 = list.children.find((r) => r.dataset.origin === origin1);
  const row2 = list.children.find((r) => r.dataset.origin === origin2);
  const rowBad = list.children.find((r) => r.dataset.origin === originBad);
  assert.ok(row1 && row2 && rowBad);

  // Invalid row MUST NEVER render Confirm Checkout!
  assert.equal(rowBad.findAll((el) => el.dataset.role === "confirm-btn").length, 0);
  assert.equal(rowBad.findAll((el) => el.dataset.role === "reject-btn").length, 1);
  assert.equal(rowBad.findAll((el) => el.dataset.role === "checkout-error").length, 1);

  // Row 1 and Row 2 each have independent per-item controls
  const r1Rail = row1.findAll((el) => el.dataset.role === "rail-select")[0];
  const r2Rail = row2.findAll((el) => el.dataset.role === "rail-select")[0];
  assert.deepEqual(r1Rail.children.map((o) => o.value), ["btc-ln", "arb-usdc", "xmr"]);
  assert.deepEqual(r2Rail.children.map((o) => o.value), ["btc-ln", "xmr", "msc-shielded"]);
  // Global default rail pref "xmr" was applied cleanly to both rows without clobbering
  assert.equal(r1Rail.value, "xmr");
  assert.equal(r2Rail.value, "xmr");

  // Mutate Row 1's per-item controls independently of Row 2
  const r1Prot = row1.findAll((el) => el.dataset.role === "protection-toggle")[0];
  const r1Undo = row1.findAll((el) => el.dataset.role === "undo-toggle")[0];
  r1Prot.checked = true;
  await r1Prot.dispatch("change");
  r1Rail.value = "arb-usdc";
  r1Undo.checked = true;
  await r1Undo.dispatch("change");

  // Click Confirm Checkout on Row 1 -> passes Row 1's exact binding & options
  const r1Confirm = row1.findAll((el) => el.dataset.role === "confirm-btn")[0];
  await r1Confirm.dispatch("click");
  assert.equal(approvedCalls.length, 1);
  assert.equal(approvedCalls[0].o, origin1);
  assert.deepEqual(approvedCalls[0].uo, {
    buyerProtection: true,
    selectedRail: "arb-usdc",
    undoWindow: true,
  });
  assert.equal(refreshed, 1);
  assert.equal(mem.raw[STORAGE_APPROVED_CHECKOUT][origin1].selected_rail, "arb-usdc");
  assert.equal(mem.raw[STORAGE_APPROVED_CHECKOUT][origin1].undo_window, true);
  assert.ok(mem.raw[STORAGE_PENDING_CHECKOUT][origin2], "origin2 remains unaffected");
});

test("updateBadge counts both pending connects and pending Freebay checkouts (excluding expired)", async () => {
  const mem = makeMemoryStorage({
    [STORAGE_PENDING]: {
      "https://connect-1.example": { origin: "https://connect-1.example", requestedAt: NOW_MS },
      "https://connect-expired.example": { origin: "https://connect-expired.example", requestedAt: NOW_MS - PENDING_TTL_MS - 1000 },
    },
    [STORAGE_PENDING_CHECKOUT]: {
      "https://shop-1.example": { origin: "https://shop-1.example", requestedAt: NOW_MS, checkout: PAY_VEC.obj },
      "https://shop-2.example": { origin: "https://shop-2.example", requestedAt: NOW_MS, checkout: ESCROW_VEC.obj },
      "https://shop-expired.example": { origin: "https://shop-expired.example", requestedAt: NOW_MS - PENDING_TTL_MS - 1000, checkout: PAY_VEC.obj },
    },
  });
  let badgeText = null;
  let badgeColor = null;
  const action = {
    async setBadgeText({ text }) { badgeText = text; },
    async setBadgeBackgroundColor({ color }) { badgeColor = color; },
  };
  const count = await updateBadge({
    getStore: async (k, fb) => (await mem.get(k))[k] ?? fb,
    action,
    now: () => NOW_MS + 1000,
  });
  assert.equal(count, 3);
  assert.equal(badgeText, "3");
  assert.equal(badgeColor, "#016fa2");

  // Empty pending -> clears badge text
  const emptyMem = makeMemoryStorage();
  const count0 = await updateBadge({
    getStore: async (k, fb) => (await emptyMem.get(k))[k] ?? fb,
    action,
    now: () => NOW_MS + 1000,
  });
  assert.equal(count0, 0);
  assert.equal(badgeText, "");
});

// ---------------------------------------------------------------------------
// 6. MV3 CSP, listener isolation, scrubDomSecrets, and static security hygiene
// ---------------------------------------------------------------------------

test("MV3 CSP, listener isolation, scrubDomSecrets, and static hygiene checks", () => {
  const html = fs.readFileSync(path.join(EXT_DIR, "popup.html"), "utf8");
  assert.doesNotMatch(html, /<script(?![^>]*src=)/);
  assert.doesNotMatch(html, /\son\w+\s*=/, "no inline event handlers");
  assert.doesNotMatch(html, /style\s*=\s*"/, "no inline styles");
  assert.ok(html.includes('id="freebay-section"'));
  assert.ok(html.includes("Pay in Anything · $0.00 BTC Sponsored Gas"));
  assert.ok(html.includes("Pending · Final in 45 min"));

  const jsFiles = [
    "popup.js",
    "background.js",
    "content.js",
    "inpage.js",
    "uri_parser.js",
    "crypto_secp256k1.js",
    "origin_utils.js",
  ];
  for (const f of jsFiles) {
    const src = fs.readFileSync(path.join(EXT_DIR, f), "utf8");
    assert.ok(!src.includes("innerHTML"), `${f} must render via textContent, never innerHTML`);
  }

  // Finding 8: popup.js must NOT import background.js (no duplicate onMessage listeners)
  const popupSrc = fs.readFileSync(path.join(EXT_DIR, "popup.js"), "utf8");
  assert.ok(!popupSrc.includes('./background.js'), "popup.js must not import background.js");
  assert.ok(popupSrc.includes('./origin_utils.js'));
  assert.ok(popupSrc.includes('freebay-pending-list'), "scrubDomSecrets clears freebay-pending-list");

  // Finding 8: background.js storage.onChanged watches STORAGE_PENDING_CHECKOUT
  const bgSrc = fs.readFileSync(path.join(EXT_DIR, "background.js"), "utf8");
  assert.match(bgSrc, /changes\[STORAGE_PENDING\]\s*\|\|\s*changes\[STORAGE_PENDING_CHECKOUT\]/);

  // Content-script & inpage allowlist parity
  const contentSrc = fs.readFileSync(path.join(EXT_DIR, "content.js"), "utf8");
  assert.ok(contentSrc.includes('"mastercoin_requestFreebayCheckout"'));
  const inpageSrc = fs.readFileSync(path.join(EXT_DIR, "inpage.js"), "utf8");
  assert.ok(inpageSrc.includes("requestFreebayCheckout"));
  assert.ok(inpageSrc.includes("mastercoin_requestFreebayCheckout"));

  // build.sh packages all extension JS modules
  const buildSh = fs.readFileSync(path.join(EXT_DIR, "build.sh"), "utf8");
  for (const mod of ["origin_utils.js", "crypto_secp256k1.js", "uri_parser.js"]) {
    assert.ok(buildSh.includes(mod), `build.sh must copy and hash ${mod}`);
  }

  const manifest = JSON.parse(fs.readFileSync(path.join(EXT_DIR, "manifest.json"), "utf8"));
  assert.doesNotMatch(manifest.content_security_policy.extension_pages, /'unsafe-inline'/);
});
