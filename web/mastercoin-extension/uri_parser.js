/**
 * Zero-dependency Mastercoin / BIP-21 payment URI parser for the browser
 * extension (`mastercoin:` and `bitcoin:` schemes).
 *
 * Security invariants:
 * - BigInt-exact 8-decimal willet arithmetic (`1..=u64::MAX`, zero float drift).
 * - Rejects duplicate query keys (parameter pollution), unknown `req-*` BIP-21
 *   critical keys, authority `//` prefixes, control characters, and oversized fields.
 * - Rejects mainnet & testnet Exodus addresses (`omnicored` skips Exodus when
 *   resolving Class C recipient outputs).
 * - Enforces optional `expectedNetwork` (`mainnet`/`testnet`/`signet`/`regtest`)
 *   against address prefix and rejects mixed-case Bech32/Bech32m.
 */

export const MAINNET_EXODUS_ADDRESS = "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P";
export const TESTNET_EXODUS_ADDRESS = "mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv";
export const MAX_URI_LENGTH = 2048;
export const MAX_TEXT_FIELD_LENGTH = 256;
const MAX_U64 = (1n << 64n) - 1n;
const WILLETS_PER_UNIT = 100000000n;

function assertNoControlChars(str, field) {
  for (let i = 0; i < str.length; i += 1) {
    const code = str.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      throw new Error(`${field} contains forbidden control character`);
    }
  }
}

export function parseExactWillets(raw) {
  if (typeof raw !== "string") {
    throw new Error("Amount must be a decimal string");
  }
  const s = raw.trim();
  if (!/^\d+(?:\.\d{1,8})?$/.test(s)) {
    throw new Error(`Invalid positive 8-decimal amount: ${raw}`);
  }
  const [wholeStr, fracRaw = ""] = s.split(".");
  const total =
    BigInt(wholeStr) * WILLETS_PER_UNIT + BigInt(fracRaw.padEnd(8, "0"));
  if (total <= 0n) {
    throw new Error("Amount must be strictly greater than zero");
  }
  if (total > MAX_U64) {
    throw new Error("Amount exceeds u64::MAX atomic units");
  }
  return total;
}

function inferAddressNetwork(addr) {
  const lower = addr.toLowerCase();
  if (lower.startsWith("bc1q") || lower.startsWith("bc1p")) {
    if (addr !== lower && addr !== addr.toUpperCase()) {
      throw new Error("Mixed-case Bech32/Bech32m address rejected");
    }
    if (addr.length < 42 || addr.length > 90) {
      throw new Error("Invalid mainnet Bech32 address length");
    }
    return "mainnet";
  }
  if (lower.startsWith("tb1q") || lower.startsWith("tb1p")) {
    if (addr !== lower && addr !== addr.toUpperCase()) {
      throw new Error("Mixed-case Bech32/Bech32m address rejected");
    }
    if (addr.length < 42 || addr.length > 90) {
      throw new Error("Invalid testnet/signet Bech32 address length");
    }
    return "testnet_or_signet";
  }
  if (lower.startsWith("bcrt1q") || lower.startsWith("bcrt1p")) {
    if (addr !== lower && addr !== addr.toUpperCase()) {
      throw new Error("Mixed-case Bech32/Bech32m address rejected");
    }
    if (addr.length < 44 || addr.length > 90) {
      throw new Error("Invalid regtest Bech32 address length");
    }
    return "regtest";
  }
  if (/^[13][1-9A-HJ-NP-Za-km-z]{25,34}$/.test(addr)) {
    return "mainnet";
  }
  if (/^[mn2][1-9A-HJ-NP-Za-km-z]{25,34}$/.test(addr)) {
    return "testnet_or_signet";
  }
  throw new Error(`Unsupported or malformed Bitcoin/Mastercoin address: ${addr}`);
}

export function parseMastercoinUri(rawUri, opts = {}) {
  if (typeof rawUri !== "string" || rawUri.length === 0 || rawUri.length > MAX_URI_LENGTH) {
    throw new Error("URI is empty or exceeds 2048-byte limit");
  }
  assertNoControlChars(rawUri, "URI");
  const trimmed = rawUri.trim();
  const colonIdx = trimmed.indexOf(":");
  if (colonIdx <= 0) {
    throw new Error("Missing URI scheme");
  }
  const scheme = trimmed.slice(0, colonIdx).toLowerCase();
  if (scheme !== "mastercoin" && scheme !== "bitcoin") {
    throw new Error(`Unsupported URI scheme: ${scheme}`);
  }
  const rest = trimmed.slice(colonIdx + 1);
  if (rest.startsWith("//")) {
    throw new Error("Authority prefix (//) is forbidden in payment URIs");
  }

  const qIdx = rest.indexOf("?");
  const address = (qIdx === -1 ? rest : rest.slice(0, qIdx)).trim();
  const rawQuery = qIdx === -1 ? "" : rest.slice(qIdx + 1);

  if (!address) {
    throw new Error("Missing recipient address in URI");
  }
  if (address === MAINNET_EXODUS_ADDRESS || address === TESTNET_EXODUS_ADDRESS) {
    throw new Error("Exodus address cannot be used as a Class C payment recipient");
  }
  const inferredNetwork = inferAddressNetwork(address);

  if (opts.expectedNetwork) {
    const exp = String(opts.expectedNetwork).toLowerCase();
    const ok =
      (exp === "mainnet" && inferredNetwork === "mainnet") ||
      ((exp === "testnet" || exp === "signet") && inferredNetwork === "testnet_or_signet") ||
      (exp === "regtest" && (inferredNetwork === "regtest" || inferredNetwork === "testnet_or_signet"));
    if (!ok) {
      throw new Error(
        `Address network (${inferredNetwork}) mismatches expected wallet network (${exp})`
      );
    }
  }

  const seenKeys = new Set();
  let propertyId = null;
  let amountAtomic = null;
  let label = null;
  let message = null;

  if (rawQuery.length > 0) {
    for (const pair of rawQuery.split("&")) {
      if (!pair) {
        throw new Error("Empty query segment in URI");
      }
      const eqIdx = pair.indexOf("=");
      if (eqIdx <= 0) {
        throw new Error(`Malformed query parameter: ${pair}`);
      }
      const key = decodeURIComponent(pair.slice(0, eqIdx).replace(/\+/g, " "));
      const val = decodeURIComponent(pair.slice(eqIdx + 1).replace(/\+/g, " "));
      assertNoControlChars(key, "query key");
      assertNoControlChars(val, "query value");

      const keyLower = key.toLowerCase();
      if (seenKeys.has(keyLower)) {
        throw new Error(`Duplicate query parameter rejected: ${key}`);
      }
      seenKeys.add(keyLower);

      if (keyLower.startsWith("req-")) {
        throw new Error(`Unsupported required BIP-21 parameter: ${key}`);
      }

      if (keyLower === "property") {
        if (!/^\d+$/.test(val)) {
          throw new Error(`Invalid property ID: ${val}`);
        }
        const pidBig = BigInt(val);
        if (pidBig < 1n || pidBig > 0xffffffffn) {
          throw new Error(`property ID out of u32 range: ${val}`);
        }
        propertyId = Number(pidBig);
      } else if (keyLower === "amount") {
        amountAtomic = parseExactWillets(val).toString();
      } else if (keyLower === "label") {
        if (val.length > MAX_TEXT_FIELD_LENGTH) {
          throw new Error("label exceeds 256 characters");
        }
        label = val;
      } else if (keyLower === "message") {
        if (val.length > MAX_TEXT_FIELD_LENGTH) {
          throw new Error("message exceeds 256 characters");
        }
        message = val;
      }
    }
  }

  return {
    scheme,
    address,
    inferred_network: inferredNetwork,
    property_id: propertyId,
    amount_atomic: amountAtomic,
    label,
    message,
  };
}
