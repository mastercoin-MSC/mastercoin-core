/**
 * Mastercoin Zero-Fee STARK Batcher & MCPM2 Envelope Client (Zero-Dep Browser / WASM / Node).
 *
 * Works standalone in any browser PWA (including `web/mastercoin-wallet` WASM wallet)
 * or Node.js 22+ using WebCrypto `crypto.subtle` — zero npm packages required.
 *
 * Features:
 * 1. Client micro-PoW solver matching `mastercoin-batcher/src/antispam.rs`
 *    (`SHA-256("MSC_ZERO_FEE_POW_V1" || network_tag || transfer_digest || nonce_le8)`).
 * 2. Zero-fee submit (`POST /v1/submit`), instant receipt (`GET /v1/receipt/<digest>`),
 *    unilateral Bitcoin L1 escape hatch (`GET /v1/escape/<digest>`), and
 *    "Settle to Bitcoin Now" (`POST /v1/settle-now`).
 * 3. `MCPM2` 121-byte envelope wire parser / view-tag inspector & 96-byte `TxViewKey` codec
 *    matching `mastercoin-batcher/src/envelope.rs`.
 * 4. Zero-fee auto-split note hygiene planner matching `mastercoin-batcher/src/clearing.rs`.
 */

export const ZERO_FEE_POW_DOMAIN = new TextEncoder().encode("MSC_ZERO_FEE_POW_V1");
export const MAX_POW_DIFFICULTY_BITS = 24;
export const MCPM2_MAGIC = "MCP2";
export const MCPM2_VERSION = 2;
export const MCPM2_ENVELOPE_LEN = 121;
export const MCPM2_TVK_LEN = 96;

export function hexToBytes(hexStr) {
  const clean = String(hexStr || "").trim().toLowerCase();
  if (clean.length % 2 !== 0 || !/^[0-9a-f]*$/.test(clean)) {
    throw new Error("invalid hex string");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function leadingZeroBits(bytes) {
  let total = 0;
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if (b === 0) {
      total += 8;
    } else {
      total += Math.clz32(b) - 24;
      break;
    }
  }
  return total;
}

async function sha256(bytes) {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error("WebCrypto crypto.subtle is required for SHA-256");
  }
  const buf = await subtle.digest("SHA-256", bytes);
  return new Uint8Array(buf);
}

/**
 * Compute the exact micro-PoW hash matching `mastercoin_batcher::pow_hash`.
 */
export async function powHash(networkTag, transferDigestBytes, nonce) {
  if (!(transferDigestBytes instanceof Uint8Array) || transferDigestBytes.length !== 32) {
    throw new Error("transferDigestBytes must be 32 bytes");
  }
  const pre = new Uint8Array(ZERO_FEE_POW_DOMAIN.length + 1 + 32 + 8);
  pre.set(ZERO_FEE_POW_DOMAIN, 0);
  pre[ZERO_FEE_POW_DOMAIN.length] = networkTag & 0xff;
  pre.set(transferDigestBytes, ZERO_FEE_POW_DOMAIN.length + 1);
  const view = new DataView(pre.buffer, pre.byteOffset + ZERO_FEE_POW_DOMAIN.length + 33, 8);
  view.setBigUint64(0, BigInt(nonce), true);
  return sha256(pre);
}

export async function verifyPow(networkTag, transferDigestBytes, nonce, difficultyBits) {
  if (difficultyBits === 0) return true;
  if (difficultyBits > MAX_POW_DIFFICULTY_BITS) return false;
  const h = await powHash(networkTag, transferDigestBytes, nonce);
  return leadingZeroBits(h) >= difficultyBits;
}

/**
 * Solve client micro-PoW for zero-fee transfer submission (0 satoshis BTC required).
 */
export async function solvePow(networkTag, transferDigestBytes, difficultyBits, maxIters = 1000000) {
  if (difficultyBits > MAX_POW_DIFFICULTY_BITS) return null;
  if (difficultyBits === 0) return 0;
  for (let nonce = 0; nonce < maxIters; nonce++) {
    const h = await powHash(networkTag, transferDigestBytes, nonce);
    if (leadingZeroBits(h) >= difficultyBits) {
      return nonce;
    }
  }
  return null;
}

/**
 * Parse and validate the 121-byte `MCPM2` envelope wire layout:
 * magic(4)="MCP2" || version(1)=2 || view_tag(2) || eph_pk(32) || ciphertext(50) || mac(32).
 */
export function parseMcpm2Envelope(envelopeHexOrBytes) {
  const bytes =
    envelopeHexOrBytes instanceof Uint8Array
      ? envelopeHexOrBytes
      : hexToBytes(envelopeHexOrBytes);
  if (bytes.length !== MCPM2_ENVELOPE_LEN) {
    throw new Error(`MCPM2 envelope must be ${MCPM2_ENVELOPE_LEN} bytes (got ${bytes.length})`);
  }
  const magic = new TextDecoder().decode(bytes.subarray(0, 4));
  if (magic !== MCPM2_MAGIC) {
    throw new Error(`invalid MCPM2 magic '${magic}'`);
  }
  const version = bytes[4];
  if (version !== MCPM2_VERSION) {
    throw new Error(`unsupported MCPM2 version ${version}`);
  }
  return {
    magic,
    version,
    viewTagHex: bytesToHex(bytes.subarray(5, 7)),
    ephemeralPubkeyHex: bytesToHex(bytes.subarray(7, 39)),
    ciphertextHex: bytesToHex(bytes.subarray(39, 89)),
    macHex: bytesToHex(bytes.subarray(89, 121)),
  };
}

/**
 * Parse a 96-byte per-transaction selective disclosure `TxViewKey`
 * (`shared_secret(32) || recipient_vpk(32) || commitment(32)`).
 */
export function parseTxViewKey(tvkHexOrBytes) {
  const bytes =
    tvkHexOrBytes instanceof Uint8Array ? tvkHexOrBytes : hexToBytes(tvkHexOrBytes);
  if (bytes.length !== MCPM2_TVK_LEN) {
    throw new Error(`TxViewKey must be ${MCPM2_TVK_LEN} bytes (got ${bytes.length})`);
  }
  return {
    sharedSecretHex: bytesToHex(bytes.subarray(0, 32)),
    recipientVpkHex: bytesToHex(bytes.subarray(32, 64)),
    commitmentHex: bytesToHex(bytes.subarray(64, 96)),
  };
}

/**
 * Zero-fee auto-split note hygiene planner (exact parity with `plan_zero_fee_auto_split`).
 */
export function planZeroFeeAutoSplit(spendableNoteAmounts, targetReadyNotes = 3, minNoteAmount = 1000000) {
  if (targetReadyNotes <= 1 || spendableNoteAmounts.length >= targetReadyNotes) {
    return null;
  }
  const minSplitTotal = BigInt(Math.max(1, minNoteAmount)) * 2n;
  let bestIdx = -1;
  let largest = -1n;
  for (let i = 0; i < spendableNoteAmounts.length; i++) {
    const amt = BigInt(spendableNoteAmounts[i]);
    if (amt >= largest) {
      largest = amt;
      bestIdx = i;
    }
  }
  if (bestIdx < 0 || largest < minSplitTotal) {
    return null;
  }
  const half = largest / 2n;
  const rem = largest - half;
  return {
    sourceNoteIndex: bestIdx,
    splitOutputs: [Number(half), Number(rem)],
    userFeeSats: 0,
  };
}

/**
 * Browser / WASM / Node HTTP client for `mastercoin-batcher` (or Desktop `/api/v1/batcher` proxy).
 */
export class MastercoinBatcherClient {
  constructor(baseUrl, { fetchImpl = globalThis.fetch, adminToken = null, desktopProxy = false } = {}) {
    if (!baseUrl) throw new Error("baseUrl is required");
    this.baseUrl = String(baseUrl).replace(/\/+$/, "");
    this.fetch = fetchImpl;
    this.adminToken = adminToken;
    this.desktopProxy = desktopProxy;
  }

  _prefix() {
    return this.desktopProxy ? "/api/v1/batcher" : "/v1";
  }

  async _json(method, path, body = undefined, extraHeaders = {}) {
    const headers = { ...extraHeaders };
    const opts = { method, headers };
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    const resp = await this.fetch(this.baseUrl + path, opts);
    const data = await resp.json();
    if (!resp.ok || data.ok === false) {
      throw new Error(data.error || `batcher HTTP ${resp.status}`);
    }
    return data;
  }

  async status() {
    return this._json("GET", `${this._prefix()}/status`);
  }

  async submitZeroFee({ wireHex, senderTag = "wasm-wallet", fundingDepositIdHex = "", powNonce = null }) {
    const wireBytes = hexToBytes(wireHex);
    let nonce = powNonce;
    if (nonce === null || nonce === undefined) {
      const st = await this.status();
      const digest = await sha256(wireBytes);
      nonce = await solvePow(st.network_tag, digest, st.pow_difficulty_bits);
      if (nonce === null) {
        throw new Error(`failed to solve ${st.pow_difficulty_bits}-bit micro-PoW`);
      }
    }
    const payload = {
      wire_hex: wireHex.trim(),
      sender_tag: senderTag,
      pow_nonce: nonce,
    };
    if (fundingDepositIdHex) {
      payload.funding_deposit_id_hex = fundingDepositIdHex.trim();
    }
    const endpoint = this.desktopProxy
      ? `${this._prefix()}/submit-zero-fee`
      : `${this._prefix()}/submit`;
    const res = await this._json("POST", endpoint, payload);
    return { ...res, solved_pow_nonce: nonce };
  }

  async receipt(transferDigest) {
    return this._json("GET", `${this._prefix()}/receipt/${encodeURIComponent(transferDigest)}`);
  }

  async escapeHatch(transferDigest) {
    return this._json("GET", `${this._prefix()}/escape/${encodeURIComponent(transferDigest)}`);
  }

  async settleToBitcoinNow({
    sponsorTxid,
    sponsorVout = 0,
    sponsorValueSats,
    sponsorChangeSpkHex = "",
    feeSats = 500,
  }) {
    const headers = {};
    if (this.adminToken && !this.desktopProxy) {
      headers["X-Batcher-Admin"] = this.adminToken;
    }
    return this._json(
      "POST",
      `${this._prefix()}/settle-now`,
      {
        sponsor_txid: sponsorTxid,
        sponsor_vout: sponsorVout,
        sponsor_value_sats: sponsorValueSats,
        sponsor_change_spk_hex: sponsorChangeSpkHex,
        fee_sats: feeSats,
      },
      headers
    );
  }
}
