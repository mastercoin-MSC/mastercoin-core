import assert from "node:assert/strict";
import test from "node:test";
import { isMainnetAddress, parseSafeInteger, parseUtxosJson, requireSignetSendSupport, validateSignetSendInput } from "../app.js";

const utxo = { txid: "11".repeat(32), vout: 0, value_sats: 100000, script_pubkey: "0014" + "00".repeat(20) };
const base = { network: "signet", kind: "btc", to: "tb1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq9e75rs", amount_sats: 5000, fee_rate_sat_vb: 1, utxos: [utxo] };

test("signet btc input accepted", () => assert.equal(validateSignetSendInput(base), null));
test("mainnet network refused", () => assert.match(validateSignetSendInput({ ...base, network: "mainnet" }), /Signet-only/));
test("mainnet addresses refused", () => {
  assert.equal(isMainnetAddress("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"), true);
  assert.equal(isMainnetAddress("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"), true);
  assert.match(validateSignetSendInput({ ...base, to: "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4" }), /Mainnet/);
});
test("dust-free validation: zero amount and bad fee refused", () => {
  assert.match(validateSignetSendInput({ ...base, amount_sats: 0 }), /amount/);
  assert.match(validateSignetSendInput({ ...base, fee_rate_sat_vb: 0 }), /Fee rate/);
  assert.match(validateSignetSendInput({ ...base, utxos: [] }), /UTXO/);
});
test("omni input requires property and amount", () => {
  assert.equal(validateSignetSendInput({ network: "regtest", kind: "omni-simple-send", to: base.to, property_id: 2, amount: 1000, fee_rate_sat_vb: 1, utxos: [utxo] }), null);
  assert.match(validateSignetSendInput({ network: "regtest", kind: "omni-simple-send", to: base.to, property_id: 0, amount: 1000, fee_rate_sat_vb: 1, utxos: [utxo] }), /property/);
});
test("exact integers: overflow refused, safe values preserved", () => {
  assert.equal(parseSafeInteger("9007199254740991", "amount"), Number.MAX_SAFE_INTEGER);
  assert.throws(() => parseSafeInteger("9007199254740992", "amount"), /exact integer range/);
  assert.match(validateSignetSendInput({ ...base, amount_sats: "9007199254740992" }), /exact integer range/);
  assert.equal(validateSignetSendInput({ ...base, amount_sats: "5000" }), null);
});
test("older wasm without signet exports is detected", () => {
  assert.match(requireSignetSendSupport({ e: {} }), /out of date/);
  assert.match(requireSignetSendSupport(null), /out of date/);
  assert.equal(requireSignetSendSupport({ e: { wasm_signet_build_send() {}, wasm_signet_sign_send() {} } }), null);
});
test("utxo json parsing", () => {
  assert.equal(parseUtxosJson(JSON.stringify([utxo])).length, 1);
  assert.throws(() => parseUtxosJson("{}"));
});
