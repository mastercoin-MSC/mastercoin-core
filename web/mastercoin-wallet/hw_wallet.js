// Zero-dependency browser Hardware Wallet Bridge for Mastercoin Web Wallet:
//   1. Ledger (Nano S+/X/Flex/Stax) — direct WebHID APDU transport (Bitcoin App v2)
//   2. Trezor (Safe 3/5, Model T, Model One) — direct WebUSB wire-protocol transport
//   3. Universal Air-Gapped BIP-174 PSBT — Coldcard, BitBox02, Jade, Keystone,
//      Passport, SeedSigner, Sparrow, and DIY Air-Gapped Old Android Phones.
//
// Zero npm dependencies, 100% compatible with strict `connect-src 'self'` CSP.

export const LEDGER_VENDOR_ID = 0x2c97;
export const LEDGER_HID_CHANNEL = 0x0101;
export const LEDGER_HID_TAG_APDU = 0x05;
export const LEDGER_PACKET_SIZE = 64;

// Ledger Bitcoin App v2 (BIP-174 / descriptor-aware) CLA & INS codes.
export const LEDGER_BTC_CLA = 0xe1;
export const LEDGER_INS_GET_EXTENDED_PUBKEY = 0x00;
export const LEDGER_INS_GET_MASTER_FINGERPRINT = 0x05;

// Official SatoshiLabs / Trezor USB VID/PID filters.
export const TREZOR_USB_FILTERS = Object.freeze([
  { vendorId: 0x1209, productId: 0x53c1 }, // Trezor Model T / Safe 3 / Safe 5 (firmware)
  { vendorId: 0x1209, productId: 0x53c0 }, // Trezor Model T / Safe 3 / Safe 5 (bootloader)
  { vendorId: 0x534c, productId: 0x0001 }, // Trezor Model One
]);

export const TREZOR_MSG_INITIALIZE = 0x0000;
export const TREZOR_MSG_GET_PUBLIC_KEY = 0x000b;
export const TREZOR_MSG_PUBLIC_KEY = 0x000c;
export const TREZOR_MSG_FAILURE = 0x0003;

/**
 * Parse a BIP-32 derivation path string (e.g. "m/84'/0'/0'") into an array of uint32 indices.
 */
export function parseBip32Path(pathStr) {
  if (typeof pathStr !== "string" || !pathStr.trim()) {
    throw new Error("BIP-32 derivation path must be non-empty");
  }
  const clean = pathStr.trim().replace(/^[mM]\//, "");
  if (!clean) return [];
  const parts = clean.split("/");
  if (parts.length > 10) {
    throw new Error("BIP-32 derivation path exceeds max depth (10)");
  }
  return parts.map((seg) => {
    const hardened = seg.endsWith("'") || seg.endsWith("h") || seg.endsWith("H");
    const numText = hardened ? seg.slice(0, -1) : seg;
    if (!/^\d+$/.test(numText)) {
      throw new Error(`Invalid BIP-32 path segment: ${seg}`);
    }
    const val = Number(numText);
    if (!Number.isSafeInteger(val) || val < 0 || val >= 0x80000000) {
      throw new Error(`BIP-32 index out of range: ${seg}`);
    }
    return hardened ? (val | 0x80000000) >>> 0 : val >>> 0;
  });
}

/**
 * Encode a BIP-32 path as [len_u8, ...big_endian_u32] for Ledger Bitcoin App v2 APDU.
 */
export function encodeLedgerBip32Path(pathStr) {
  const indices = parseBip32Path(pathStr);
  const out = new Uint8Array(1 + indices.length * 4);
  out[0] = indices.length;
  const dv = new DataView(out.buffer);
  for (let i = 0; i < indices.length; i++) {
    dv.setUint32(1 + i * 4, indices[i], false);
  }
  return out;
}

/**
 * Build a raw Ledger APDU command buffer: [CLA, INS, P1, P2, Lc, ...data].
 */
export function buildLedgerApdu(cla, ins, p1, p2, data = new Uint8Array(0)) {
  if (data.length > 255) {
    throw new Error("Ledger APDU data exceeds 255 bytes");
  }
  const apdu = new Uint8Array(5 + data.length);
  apdu[0] = cla & 0xff;
  apdu[1] = ins & 0xff;
  apdu[2] = p1 & 0xff;
  apdu[3] = p2 & 0xff;
  apdu[4] = data.length & 0xff;
  apdu.set(data, 5);
  return apdu;
}

/**
 * Frame a Ledger APDU into 64-byte HID transport packets (channel 0x0101, tag 0x05).
 */
export function frameLedgerHidPackets(apduBytes) {
  const packets = [];
  let offset = 0;
  let seq = 0;

  while (offset < apduBytes.length || seq === 0) {
    const pkt = new Uint8Array(LEDGER_PACKET_SIZE);
    const dv = new DataView(pkt.buffer);
    dv.setUint16(0, LEDGER_HID_CHANNEL, false);
    pkt[2] = LEDGER_HID_TAG_APDU;
    dv.setUint16(3, seq, false);

    let cursor = 5;
    if (seq === 0) {
      dv.setUint16(5, apduBytes.length, false);
      cursor = 7;
    }
    const chunkLen = Math.min(LEDGER_PACKET_SIZE - cursor, apduBytes.length - offset);
    if (chunkLen > 0) {
      pkt.set(apduBytes.subarray(offset, offset + chunkLen), cursor);
      offset += chunkLen;
    }
    packets.push(pkt);
    seq++;
  }
  return packets;
}

/**
 * Reassemble 64-byte Ledger HID response packets into { data, sw }.
 */
export function unframeLedgerHidPackets(packets) {
  if (!Array.isArray(packets) || packets.length === 0) {
    throw new Error("No Ledger HID response packets received");
  }
  const first = packets[0];
  if (first.length < 7) throw new Error("Truncated Ledger HID response packet");
  const dv0 = new DataView(first.buffer, first.byteOffset, first.byteLength);
  const channel = dv0.getUint16(0, false);
  const tag = first[2];
  const seq0 = dv0.getUint16(3, false);
  if (channel !== LEDGER_HID_CHANNEL || tag !== LEDGER_HID_TAG_APDU || seq0 !== 0) {
    throw new Error("Invalid Ledger HID response header");
  }
  const totalLen = dv0.getUint16(5, false);
  if (totalLen < 2 || totalLen > 4096) {
    throw new Error(`Invalid Ledger APDU response length: ${totalLen}`);
  }
  const buf = new Uint8Array(totalLen);
  let written = 0;

  for (let i = 0; i < packets.length && written < totalLen; i++) {
    const pkt = packets[i];
    const headerLen = i === 0 ? 7 : 5;
    const take = Math.min(pkt.length - headerLen, totalLen - written);
    buf.set(pkt.subarray(headerLen, headerLen + take), written);
    written += take;
  }
  if (written < totalLen) {
    throw new Error("Incomplete Ledger HID response");
  }
  const sw = (buf[totalLen - 2] << 8) | buf[totalLen - 1];
  return { data: buf.subarray(0, totalLen - 2), sw };
}

/**
 * Encode a Trezor protobuf varint (unsigned).
 */
function encodeProtobufVarint(value) {
  let v = value >>> 0;
  const out = [];
  while (v >= 0x80) {
    out.push((v & 0x7f) | 0x80);
    v >>>= 7;
  }
  out.push(v);
  return out;
}

/**
 * Encode a Trezor GetPublicKey protobuf payload:
 *   field 1 (repeated uint32 address_n): wire type 0 (tag 0x08)
 *   field 4 (optional string coin_name): wire type 2 (tag 0x22)
 */
export function encodeTrezorGetPublicKeyProtobuf(pathStr, coinName = "Bitcoin") {
  const indices = parseBip32Path(pathStr);
  const bytes = [];
  for (const idx of indices) {
    bytes.push(0x08, ...encodeProtobufVarint(idx));
  }
  const coinBytes = new TextEncoder().encode(coinName);
  bytes.push(0x22, ...encodeProtobufVarint(coinBytes.length), ...coinBytes);
  return new Uint8Array(bytes);
}

/**
 * Frame a Trezor v1/v2 wire message into 64-byte USB HID packets:
 * Packet 0: ['?', '#', '#', msg_type_be16, msg_len_be32, ...payload]
 * Packet N: ['?', ...payload]
 */
export function encodeTrezorWireMessage(msgType, payload = new Uint8Array(0)) {
  const packets = [];
  let offset = 0;
  let first = true;

  while (first || offset < payload.length) {
    const pkt = new Uint8Array(64);
    pkt[0] = 0x3f; // '?'
    let cursor = 1;
    if (first) {
      pkt[1] = 0x23; // '#'
      pkt[2] = 0x23; // '#'
      const dv = new DataView(pkt.buffer);
      dv.setUint16(3, msgType & 0xffff, false);
      dv.setUint32(5, payload.length >>> 0, false);
      cursor = 9;
      first = false;
    }
    const take = Math.min(64 - cursor, payload.length - offset);
    if (take > 0) {
      pkt.set(payload.subarray(offset, offset + take), cursor);
      offset += take;
    }
    packets.push(pkt);
  }
  return packets;
}

/**
 * Decode the header of a Trezor 64-byte response packet.
 */
export function decodeTrezorWireHeader(packet) {
  if (!packet || packet.length < 9) {
    throw new Error("Truncated Trezor wire packet");
  }
  if (packet[0] !== 0x3f || packet[1] !== 0x23 || packet[2] !== 0x23) {
    throw new Error("Invalid Trezor wire magic (expected '?##')");
  }
  const dv = new DataView(packet.buffer, packet.byteOffset, packet.byteLength);
  return {
    msgType: dv.getUint16(3, false),
    msgLen: dv.getUint32(5, false),
    firstChunk: packet.subarray(9),
  };
}

/**
 * Extract the `xpub` string (field 2, wire type 2, tag 0x12) from a Trezor PublicKey protobuf.
 */
export function parseTrezorPublicKeyXpub(payload) {
  let i = 0;
  while (i < payload.length) {
    const tag = payload[i++];
    const fieldNum = tag >>> 3;
    const wireType = tag & 0x07;
    if (wireType === 0) {
      while (i < payload.length && (payload[i++] & 0x80) !== 0) {}
    } else if (wireType === 2) {
      let len = 0;
      let shift = 0;
      while (i < payload.length) {
        const b = payload[i++];
        len |= (b & 0x7f) << shift;
        if ((b & 0x80) === 0) break;
        shift += 7;
      }
      if (i + len > payload.length) throw new Error("Truncated Trezor protobuf field");
      if (fieldNum === 2) {
        return new TextDecoder().decode(payload.subarray(i, i + len));
      }
      i += len;
    } else if (wireType === 5) {
      i += 4;
    } else if (wireType === 1) {
      i += 8;
    } else {
      throw new Error(`Unsupported protobuf wire type: ${wireType}`);
    }
  }
  return null;
}

export function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function psbtBase64ToBytes(b64) {
  const clean = b64.replace(/\s+/g, "");
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function bytesToPsbtBase64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

/**
 * Report live browser hardware transport capabilities.
 */
export function getHardwareCapabilities() {
  const hasHid = typeof navigator !== "undefined" && Boolean(navigator.hid);
  const hasUsb = typeof navigator !== "undefined" && Boolean(navigator.usb);
  return {
    webHid: hasHid,
    webUsb: hasUsb,
    airGappedPsbt: true,
  };
}

async function exchangeLedgerHid(device, apduBytes, timeoutMs = 15000) {
  const packets = frameLedgerHidPackets(apduBytes);
  const received = [];
  let expectedLen = null;
  let collectedPayload = 0;

  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      device.removeEventListener("inputreport", onReport);
      reject(new Error("Ledger timed out — make sure your device is unlocked and the Bitcoin app is open."));
    }, timeoutMs);

    const onReport = (ev) => {
      const pkt = new Uint8Array(ev.data.buffer, ev.data.byteOffset, ev.data.byteLength);
      received.push(pkt);
      if (received.length === 1 && pkt.length >= 7) {
        const dv = new DataView(pkt.buffer, pkt.byteOffset, pkt.byteLength);
        expectedLen = dv.getUint16(5, false);
        collectedPayload += pkt.length - 7;
      } else {
        collectedPayload += Math.max(0, pkt.length - 5);
      }
      if (expectedLen !== null && collectedPayload >= expectedLen) {
        clearTimeout(timer);
        device.removeEventListener("inputreport", onReport);
        try {
          resolve(unframeLedgerHidPackets(received));
        } catch (err) {
          reject(err);
        }
      }
    };

    device.addEventListener("inputreport", onReport);
    (async () => {
      try {
        for (const pkt of packets) {
          await device.sendReport(0, pkt);
        }
      } catch (err) {
        clearTimeout(timer);
        device.removeEventListener("inputreport", onReport);
        reject(err);
      }
    })();
  });
}

/**
 * Connect directly to a Ledger hardware wallet over WebHID (Chrome/Brave/Edge),
 * read master fingerprint + BIP-84 extended public key (no private keys ever leave Ledger).
 */
export async function connectLedgerWebHid(pathStr = "m/84'/0'/0'") {
  if (typeof navigator === "undefined" || !navigator.hid) {
    throw new Error(
      "WebHID is not available in this browser. Use Chrome, Brave, or Edge over HTTPS — or use Air-Gapped PSBT / Watch-Only below."
    );
  }
  const devices = await navigator.hid.requestDevice({
    filters: [{ vendorId: LEDGER_VENDOR_ID }],
  });
  if (!devices || devices.length === 0) {
    throw new Error("No Ledger device selected.");
  }
  const device = devices[0];
  if (!device.opened) await device.open();

  try {
    const fpApdu = buildLedgerApdu(LEDGER_BTC_CLA, LEDGER_INS_GET_MASTER_FINGERPRINT, 0x00, 0x00);
    const fpResp = await exchangeLedgerHid(device, fpApdu);
    if (fpResp.sw !== 0x9000 || fpResp.data.length < 4) {
      throw new Error(
        `Ledger returned status 0x${fpResp.sw.toString(16)} — open the Bitcoin app on your Ledger and try again.`
      );
    }
    const fingerprint = bytesToHex(fpResp.data.subarray(0, 4));

    const pathPayload = encodeLedgerBip32Path(pathStr);
    const xpubData = new Uint8Array(1 + pathPayload.length);
    xpubData[0] = 0x00; // display = false
    xpubData.set(pathPayload, 1);
    const xpubApdu = buildLedgerApdu(LEDGER_BTC_CLA, LEDGER_INS_GET_EXTENDED_PUBKEY, 0x00, 0x00, xpubData);
    const xpubResp = await exchangeLedgerHid(device, xpubApdu);
    if (xpubResp.sw !== 0x9000) {
      throw new Error(`Ledger GetExtendedPubkey failed (0x${xpubResp.sw.toString(16)}).`);
    }
    const xpub = new TextDecoder().decode(xpubResp.data).trim();
    const cleanPath = pathStr.replace(/^[mM]\//, "");
    return {
      signer_kind: "ledger",
      label: device.productName || "Ledger Hardware Wallet",
      fingerprint,
      xpub,
      descriptor: `wpkh([${fingerprint}/${cleanPath}]${xpub}/0/*)`,
    };
  } finally {
    if (device.opened) {
      await device.close().catch(() => {});
    }
  }
}

/**
 * Connect directly to a Trezor hardware wallet over WebUSB (Chrome/Brave/Edge),
 * send Initialize + GetPublicKey for BIP-84 account xpub (no private keys ever leave Trezor).
 */
export async function connectTrezorWebUsb(pathStr = "m/84'/0'/0'", coinName = "Bitcoin") {
  if (typeof navigator === "undefined" || !navigator.usb) {
    throw new Error(
      "WebUSB is not available in this browser. Use Chrome, Brave, or Edge over HTTPS — or use Air-Gapped PSBT / Watch-Only below."
    );
  }
  const device = await navigator.usb.requestDevice({ filters: TREZOR_USB_FILTERS });
  await device.open();
  try {
    if (device.configuration === null) {
      await device.selectConfiguration(1);
    }
    await device.claimInterface(0);
    const iface = device.configuration.interfaces[0].alternate;
    const epOut = iface.endpoints.find((e) => e.direction === "out");
    const epIn = iface.endpoints.find((e) => e.direction === "in");
    if (!epOut || !epIn) {
      throw new Error("Trezor USB endpoints not found.");
    }

    const sendAndRecv = async (msgType, payload = new Uint8Array(0)) => {
      const pkts = encodeTrezorWireMessage(msgType, payload);
      for (const pkt of pkts) {
        await device.transferOut(epOut.endpointNumber, pkt);
      }
      const first = await device.transferIn(epIn.endpointNumber, 64);
      const firstBytes = new Uint8Array(first.data.buffer, first.data.byteOffset, first.data.byteLength);
      const hdr = decodeTrezorWireHeader(firstBytes);
      const full = new Uint8Array(hdr.msgLen);
      let written = Math.min(hdr.firstChunk.length, hdr.msgLen);
      full.set(hdr.firstChunk.subarray(0, written), 0);
      while (written < hdr.msgLen) {
        const next = await device.transferIn(epIn.endpointNumber, 64);
        const nb = new Uint8Array(next.data.buffer, next.data.byteOffset, next.data.byteLength);
        const take = Math.min(nb.length - 1, hdr.msgLen - written);
        full.set(nb.subarray(1, 1 + take), written);
        written += take;
      }
      return { msgType: hdr.msgType, payload: full };
    };

    await sendAndRecv(TREZOR_MSG_INITIALIZE);
    const reqPayload = encodeTrezorGetPublicKeyProtobuf(pathStr, coinName);
    const resp = await sendAndRecv(TREZOR_MSG_GET_PUBLIC_KEY, reqPayload);
    if (resp.msgType === TREZOR_MSG_FAILURE) {
      throw new Error("Trezor rejected GetPublicKey — unlock your Trezor with PIN/passphrase and retry.");
    }
    if (resp.msgType !== TREZOR_MSG_PUBLIC_KEY) {
      throw new Error(`Unexpected Trezor response message type: 0x${resp.msgType.toString(16)}`);
    }
    const xpub = parseTrezorPublicKeyXpub(resp.payload);
    if (!xpub) {
      throw new Error("Trezor response did not include an xpub.");
    }
    const cleanPath = pathStr.replace(/^[mM]\//, "");
    return {
      signer_kind: "trezor",
      label: device.productName || "Trezor Hardware Wallet",
      fingerprint: "",
      xpub,
      descriptor: `wpkh([00000000/${cleanPath}]${xpub}/0/*)`,
    };
  } finally {
    await device.close().catch(() => {});
  }
}
