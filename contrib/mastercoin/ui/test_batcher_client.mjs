import assert from "node:assert/strict";
import {
  MastercoinBatcherClient,
  MCPM2_ENVELOPE_LEN,
  MCPM2_TVK_LEN,
  bytesToHex,
  hexToBytes,
  leadingZeroBits,
  parseMcpm2Envelope,
  parseTxViewKey,
  planZeroFeeAutoSplit,
  powHash,
  solvePow,
  verifyPow,
} from "./batcher_client.js";

async function run() {
  // 1. Micro-PoW solver + verifier + tamper detection (exact parity with Rust antispam.rs)
  const digest = new Uint8Array(32).fill(0x42);
  const nonce = await solvePow(2, digest, 8, 100000);
  assert.notEqual(nonce, null, "must solve 8-bit micro-PoW");
  assert.equal(await verifyPow(2, digest, nonce, 8), true);
  const h = await powHash(2, digest, nonce);
  assert.ok(leadingZeroBits(h) >= 8);
  // Tampering digest invalidates PoW
  const badDigest = new Uint8Array(digest);
  badDigest[0] ^= 0xff;
  assert.equal(await verifyPow(2, badDigest, nonce, 16), false);

  // 2. MCPM2 121-byte envelope wire parser & 96-byte TxViewKey parser
  const env = new Uint8Array(MCPM2_ENVELOPE_LEN);
  env.set(new TextEncoder().encode("MCP2"), 0);
  env[4] = 2;
  env[5] = 0xab;
  env[6] = 0xcd;
  env.fill(0x11, 7, 39);
  env.fill(0x22, 39, 89);
  env.fill(0x33, 89, 121);
  const parsedEnv = parseMcpm2Envelope(bytesToHex(env));
  assert.equal(parsedEnv.magic, "MCP2");
  assert.equal(parsedEnv.version, 2);
  assert.equal(parsedEnv.viewTagHex, "abcd");
  assert.equal(parsedEnv.ephemeralPubkeyHex.length, 64);
  assert.equal(parsedEnv.macHex.length, 64);
  assert.throws(() => parseMcpm2Envelope(env.subarray(0, 100)));

  const tvk = new Uint8Array(MCPM2_TVK_LEN);
  tvk.fill(0xaa, 0, 32);
  tvk.fill(0xbb, 32, 64);
  tvk.fill(0xcc, 64, 96);
  const parsedTvk = parseTxViewKey(bytesToHex(tvk));
  assert.equal(parsedTvk.sharedSecretHex, "aa".repeat(32));
  assert.equal(parsedTvk.recipientVpkHex, "bb".repeat(32));
  assert.equal(parsedTvk.commitmentHex, "cc".repeat(32));
  assert.throws(() => parseTxViewKey("00".repeat(32)));

  // 3. Auto-split note hygiene planner
  const plan = planZeroFeeAutoSplit([100000000], 3, 1000000);
  assert.deepEqual(plan, {
    sourceNoteIndex: 0,
    splitOutputs: [50000000, 50000000],
    userFeeSats: 0,
  });
  assert.equal(planZeroFeeAutoSplit([10000000, 20000000, 30000000], 3, 1000000), null);

  // 4. MastercoinBatcherClient mocked HTTP roundtrip (zero-fee submit + auto PoW + Settle to Bitcoin Now)
  const calls = [];
  const fakeFetch = async (url, opts) => {
    calls.push({ url, method: opts.method, headers: opts.headers, body: opts.body });
    if (url.endsWith("/v1/status")) {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          ok: true,
          network_tag: 2,
          pow_difficulty_bits: 6,
          user_fee_sats: 0,
          pending_count: 0,
          target_batch_size: 64,
        }),
      };
    }
    if (url.endsWith("/v1/submit")) {
      const parsed = JSON.parse(opts.body);
      assert.equal(typeof parsed.pow_nonce, "number");
      return {
        ok: true,
        status: 200,
        json: async () => ({
          ok: true,
          transfer_digest: "ee".repeat(32),
          batch_id: 1,
          seq_index: 0,
          user_fee_sats: 0,
          status: "sequenced_off_chain",
        }),
      };
    }
    if (url.endsWith("/v1/settle-now")) {
      assert.equal(opts.headers["X-Batcher-Admin"], "tok-123");
      return {
        ok: true,
        status: 200,
        json: async () => ({
          ok: true,
          batch_id: 1,
          tx_count: 1,
          anchor_txid: "ff".repeat(32),
          user_fee_sats: 0,
        }),
      };
    }
    throw new Error("unexpected url " + url);
  };

  const client = new MastercoinBatcherClient("http://127.0.0.1:18900", {
    fetchImpl: fakeFetch,
    adminToken: "tok-123",
  });
  const sub = await client.submitZeroFee({ wireHex: "deadbeef", senderTag: "wasm-alice" });
  assert.equal(sub.user_fee_sats, 0);
  assert.equal(sub.status, "sequenced_off_chain");
  assert.equal(typeof sub.solved_pow_nonce, "number");

  const settled = await client.settleToBitcoinNow({
    sponsorTxid: "aa".repeat(32),
    sponsorValueSats: 50000,
    sponsorChangeSpkHex: "5120010203",
    feeSats: 500,
  });
  assert.equal(settled.batch_id, 1);
  assert.equal(settled.user_fee_sats, 0);
  assert.equal(calls.length, 3);

  // Sanity check hex roundtrip
  assert.equal(bytesToHex(hexToBytes("01abff")), "01abff");
  console.log("batcher_client.js tests: ALL PASSED");
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
