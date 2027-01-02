import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  LEDGER_BTC_CLA,
  LEDGER_INS_GET_MASTER_FINGERPRINT,
  TREZOR_MSG_GET_PUBLIC_KEY,
  buildLedgerApdu,
  bytesToPsbtBase64,
  decodeTrezorWireHeader,
  encodeLedgerBip32Path,
  encodeTrezorGetPublicKeyProtobuf,
  encodeTrezorWireMessage,
  frameLedgerHidPackets,
  parseBip32Path,
  parseTrezorPublicKeyXpub,
  psbtBase64ToBytes,
  unframeLedgerHidPackets,
} from "../hw_wallet.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const distDir = path.resolve(__dirname, "../dist");

test("Ledger WebHID APDU framing & BIP-32 path encoding roundtrip", () => {
  const pathIndices = parseBip32Path("m/84'/0'/0'");
  assert.deepEqual(pathIndices, [0x80000054, 0x80000000, 0x80000000]);

  const encodedPath = encodeLedgerBip32Path("m/84'/0'/0'");
  assert.equal(encodedPath.length, 1 + 12);
  assert.equal(encodedPath[0], 3);

  const apdu = buildLedgerApdu(LEDGER_BTC_CLA, LEDGER_INS_GET_MASTER_FINGERPRINT, 0, 0);
  const pkts = frameLedgerHidPackets(apdu);
  assert.equal(pkts.length, 1);
  assert.equal(pkts[0].length, 64);
  assert.equal(pkts[0][0], 0x01);
  assert.equal(pkts[0][1], 0x01);
  assert.equal(pkts[0][2], 0x05);

  // Build synthetic Ledger HID response: [0xd3, 0x4d, 0xb3, 0x3f, 0x90, 0x00]
  const respPayload = new Uint8Array([0xd3, 0x4d, 0xb3, 0x3f, 0x90, 0x00]);
  const respPkts = frameLedgerHidPackets(respPayload);
  const unframed = unframeLedgerHidPackets(respPkts);
  assert.equal(unframed.sw, 0x9000);
  assert.deepEqual(Array.from(unframed.data), [0xd3, 0x4d, 0xb3, 0x3f]);
});

test("Trezor WebUSB wire framing & PublicKey protobuf parser roundtrip", () => {
  const reqPb = encodeTrezorGetPublicKeyProtobuf("m/84'/0'/0'", "Bitcoin");
  assert.ok(reqPb.length > 10);

  const pkts = encodeTrezorWireMessage(TREZOR_MSG_GET_PUBLIC_KEY, reqPb);
  assert.equal(pkts.length, 1);
  assert.equal(pkts[0].length, 64);

  const hdr = decodeTrezorWireHeader(pkts[0]);
  assert.equal(hdr.msgType, TREZOR_MSG_GET_PUBLIC_KEY);
  assert.equal(hdr.msgLen, reqPb.length);

  // Synthetic PublicKey protobuf: field 2 (tag 0x12) = "xpub6TEST..."
  const xpubStr = "xpub6BosfCnifzxcFwrSzQiqu2DBVTshkCXacvNsWGYJVVhhawA7d4R5WSWGFNbi8Aw6ZRc1brxMyWMzG3DSSSSoekkudhUd9yLb6qx39T9nMdj";
  const xpubBytes = new TextEncoder().encode(xpubStr);
  const pb = new Uint8Array(2 + xpubBytes.length);
  pb[0] = 0x12;
  pb[1] = xpubBytes.length;
  pb.set(xpubBytes, 2);
  assert.equal(parseTrezorPublicKeyXpub(pb), xpubStr);
});

test("live mastercoin_wasm.wasm hardware wallet watch-only & Class C PSBT roundtrip", async () => {
  const wasmPath = path.join(distDir, "mastercoin_wasm.wasm");
  assert.ok(fs.existsSync(wasmPath), "Run bash web/mastercoin-wallet/build.sh first");

  const { instance } = await WebAssembly.instantiate(fs.readFileSync(wasmPath), {});
  const e = instance.exports;
  const enc = new TextEncoder();
  const dec = new TextDecoder();

  function call(fn, obj) {
    const raw = enc.encode(JSON.stringify(obj));
    const ptr = e.wasm_alloc(raw.length + 1);
    const mem = new Uint8Array(e.memory.buffer);
    mem.set(raw, ptr);
    mem[ptr + raw.length] = 0;
    const outPtr = fn(ptr);
    e.wasm_free(ptr, raw.length + 1);
    const mem2 = new Uint8Array(e.memory.buffer);
    let end = outPtr;
    while (mem2[end] !== 0) end++;
    const parsed = JSON.parse(dec.decode(mem2.subarray(outPtr, end)));
    e.wasm_free_string(outPtr);
    return parsed;
  }

  // 1. Watch-only accepts Ledger, Trezor, and DIY Old Android air-gapped signers
  const okAndroid = call(e.wasm_hw_validate_watch_only, {
    label: "Old Pixel Airgap",
    signer_kind: "android_airgap",
    fingerprint: "a1b2c3d4",
    descriptor: "wpkh([a1b2c3d4/84'/0'/0']xpub6BosfCnifzxcFwrSzQiqu2DBVTshkCXacvNsWGYJVVhhawA7d4R5WSWGFNbi8Aw6ZRc1brxMyWMzG3DSSSSoekkudhUd9yLb6qx39T9nMdj/0/*)",
    network: "mainnet",
  });
  assert.equal(okAndroid.ok, true);
  assert.equal(okAndroid.watch_only, true);

  // 2. Watch-only strictly refuses xprv private keys
  const badXprv = call(e.wasm_hw_validate_watch_only, {
    label: "Bad",
    signer_kind: "ledger",
    descriptor: "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi",
  });
  assert.equal(badXprv.ok, false);
  assert.match(badXprv.error, /refusing private key/i);

  // 3. Build Class C PSBT & verify highest-vout recipient + inspect roundtrip
  const built = call(e.wasm_hw_build_class_c_psbt, {
    network: "mainnet",
    property_id: 31,
    amount_atomic: 100000000,
    recipient: "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
    txid: "2222222222222222222222222222222222222222222222222222222222222222",
    vout: 0,
    input_sats: 40000,
    input_address: "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
    change_address: "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
    fee_sats: 1000,
  });
  assert.equal(built.ok, true);
  assert.equal(built.recipient_vout, 2);
  assert.equal(built.output_count, 3);

  // Roundtrip base64 <-> Uint8Array
  const psbtBytes = psbtBase64ToBytes(built.psbt_base64);
  assert.equal(bytesToPsbtBase64(psbtBytes), built.psbt_base64);

  const inspected = call(e.wasm_hw_inspect_psbt, { psbt_base64: built.psbt_base64 });
  assert.equal(inspected.ok, true);
  assert.equal(inspected.class_c_detected, true);
  assert.equal(inspected.property_id, 31);
  assert.equal(inspected.amount_atomic, 100000000);
  assert.equal(inspected.recipient_vout, 2);
  assert.equal(inspected.exodus_safe, true);
  assert.equal(inspected.is_signed, false);

  // 4. ExodusAddress MUST be blocked
  const badExodus = call(e.wasm_hw_build_class_c_psbt, {
    network: "mainnet",
    property_id: 1,
    amount_atomic: 100000000,
    recipient: "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P",
    txid: "2222222222222222222222222222222222222222222222222222222222222222",
    vout: 0,
    input_sats: 40000,
    input_address: "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
    fee_sats: 1000,
  });
  assert.equal(badExodus.ok, false);
  assert.match(badExodus.error, /ExodusAddress/);

  // 5. Legacy P2PKH funding input without prev_tx_hex MUST fail closed (CVE-2020-14199)
  const boatPrevTx =
    "01000000011111111111111111111111111111111111111111111111111111111111111111ffffffff0111feffffff0120a10700000000001976a9147680adec8eabcabac676be9e83854ade0bd22cdb88ac00000000";
  const boatTxid = "b626a601da0f25d18e6f6651af5c324f4b0cdb1cc0606970ccf20a0803af6b4b";
  const legacyNoPrev = call(e.wasm_hw_build_class_c_psbt, {
    network: "mainnet",
    property_id: 31,
    amount_atomic: 100000000,
    recipient: "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
    txid: boatTxid,
    vout: 0,
    input_sats: 500000,
    input_address: "1BoatSLRHtKNngkdXEeobR76b53LETtpyT",
    change_address: "1BoatSLRHtKNngkdXEeobR76b53LETtpyT",
    fee_sats: 1000,
  });
  assert.equal(legacyNoPrev.ok, false);
  assert.match(legacyNoPrev.error, /prev_tx_hex/i);

  // 6. Legacy P2PKH funding input WITH valid prev_tx_hex succeeds and inspects cleanly
  const legacyOk = call(e.wasm_hw_build_class_c_psbt, {
    network: "mainnet",
    property_id: 31,
    amount_atomic: 100000000,
    recipient: "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
    txid: boatTxid,
    vout: 0,
    input_sats: 500000,
    input_address: "1BoatSLRHtKNngkdXEeobR76b53LETtpyT",
    change_address: "1BoatSLRHtKNngkdXEeobR76b53LETtpyT",
    fee_sats: 1000,
    prev_tx_hex: boatPrevTx,
  });
  assert.equal(legacyOk.ok, true);
  assert.equal(legacyOk.recipient_vout, 2);
  const legacyInspected = call(e.wasm_hw_inspect_psbt, { psbt_base64: legacyOk.psbt_base64 });
  assert.equal(legacyInspected.ok, true);
  assert.equal(legacyInspected.recipient_vout, 2);

  // 7. Trailing garbage byte after last PSBT output map MUST fail canonical inspection
  const withTrailing = new Uint8Array(psbtBytes.length + 1);
  withTrailing.set(psbtBytes, 0);
  withTrailing[psbtBytes.length] = 0x00;
  const badTrailing = call(e.wasm_hw_inspect_psbt, {
    psbt_base64: bytesToPsbtBase64(withTrailing),
  });
  assert.equal(badTrailing.ok, false);
  assert.match(badTrailing.error, /trailing/i);
});
