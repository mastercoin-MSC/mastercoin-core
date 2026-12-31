import assert from "node:assert/strict";
import test from "node:test";
import { isMainnetAddress, parseSafeInteger, parseUtxosJson, requireSignetSendSupport, reviewedSignetParamsMatch, signetParamsFingerprint, validateSignetSendInput } from "../app.js";

const utxo = { txid: "11".repeat(32), vout: 0, value_sats: 100000, script_pubkey: "0014" + "00".repeat(20) };
const base = { network: "signet", kind: "btc", to: "tb1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq9e75rs", change_address: "tb1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq9e75rs", amount_sats: 5000, fee_rate_sat_vb: 1, utxos: [utxo] };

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
  assert.equal(validateSignetSendInput({ network: "regtest", kind: "omni-simple-send", to: base.to, change_address: base.change_address, property_id: 2, amount: 1000, fee_rate_sat_vb: 1, utxos: [utxo] }), null);
  assert.match(validateSignetSendInput({ network: "regtest", kind: "omni-simple-send", to: base.to, change_address: base.change_address, property_id: 0, amount: 1000, fee_rate_sat_vb: 1, utxos: [utxo] }), /property/);
});
test("change address is validated", () => {
  const { change_address, ...noChange } = base;
  assert.match(validateSignetSendInput(noChange), /change address/);
  assert.match(validateSignetSendInput({ ...base, change_address: "" }), /change address/);
  assert.match(validateSignetSendInput({ ...base, change_address: "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa" }), /Mainnet change/);
  assert.match(validateSignetSendInput({ ...base, change_address: "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4" }), /Mainnet change/);
  assert.equal(validateSignetSendInput({ ...base, change: base.change_address, change_address: undefined }), null);
});
test("reviewed params must match the current form", () => {
  assert.equal(reviewedSignetParamsMatch(base, { ...base }), true);
  assert.equal(reviewedSignetParamsMatch(base, { ...base, amount_sats: 5001 }), false);
  assert.equal(reviewedSignetParamsMatch(base, { ...base, to: "tb1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq9e75rs".replace("9e75", "9e76") }), false);
  assert.equal(reviewedSignetParamsMatch(base, { ...base, change_address: "mqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq9e75rs" }), false);
  assert.equal(reviewedSignetParamsMatch(base, { ...base, utxos: [{ ...utxo, value_sats: 99999 }] }), false);
  assert.equal(reviewedSignetParamsMatch(null, base), false);
  assert.equal(reviewedSignetParamsMatch(base, null), false);
  assert.notEqual(signetParamsFingerprint(base), signetParamsFingerprint({ ...base, fee_rate_sat_vb: 2 }));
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
  assert.match(requireSignetSendSupport({ e: { wasm_signet_build_send() {}, wasm_signet_sign_send() {} } }), /out of date/);
  assert.equal(requireSignetSendSupport({ e: { wasm_signet_build_send() {}, wasm_signet_sign_send() {}, wasm_signet_wallet_addresses() {} } }), null);
});
test("utxo json parsing", () => {
  assert.equal(parseUtxosJson(JSON.stringify([utxo])).length, 1);
  assert.throws(() => parseUtxosJson("{}"));
});
