/**
 * Strict Origin & SSRF URL validation aligned with
 * `doc/mastercoin/FEDERATED-COMMERCE-DISCOVERY.md` §2.1 and
 * `contrib/mastercoin/discovery-indexer/catalog_crawler.py`.
 *
 * Enforces:
 * - `https://` public DNS hosts only (or Tor v3 `http://<56-char-base32>.onion:<port>` when `allowOnion: true`)
 * - Rejects userinfo (`user@host`), fragments, query strings, raw IPv4/IPv6 literals,
 *   obfuscated numeric IPs (decimal/octal/hex), private/loopback/link-local/CGNAT/ULA IPs,
 *   non-public TLDs (`.localhost`, `.local`, `.internal`, `.lan`, `.home`, `.home.arpa`, `.intranet`),
 *   control characters, path traversal, and cross-origin/downgrade redirects.
 */

import { hasControlChars, isAscii } from "./crypto.mjs";

const DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const TLD_RE = /^[a-z]{2,63}$/;
const PORT_RE = /^[1-9][0-9]{0,4}$/;
const ONION_HOST_RE = /^[a-z2-7]{56}\.onion$/;
const CATALOG_SUBPATH_RE = /^\/\.well-known\/mastercoin-catalog\/[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.json$/;
const IPV4_DOTTED_RE = /^[0-9]{1,3}(?:\.[0-9]{1,3}){3}$/;
const OBFUSCATED_IP_RE = /^(?:0x[0-9a-f]+|0[0-7]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|0[0-7]+|[0-9]+))*$/i;

const BLOCKED_HOST_EXACT = new Set([
  "localhost",
  "ip6-localhost",
  "ip6-loopback",
  "broadcasthost",
  "metadata.google.internal",
  "metadata",
]);

const BLOCKED_HOST_SUFFIXES = Object.freeze([
  ".localhost",
  ".local",
  ".internal",
  ".lan",
  ".home",
  ".home.arpa",
  ".intranet",
  ".localdomain",
  ".corp",
]);

/**
 * Parse an IPv4 dotted-quad string into 4 octets, or null if not valid IPv4.
 * @param {string} ip
 * @returns {number[] | null}
 */
function parseIpv4Octets(ip) {
  if (!IPV4_DOTTED_RE.test(ip)) return null;
  const parts = ip.split(".").map((p) => Number(p));
  if (parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return parts;
}

/**
 * Return true if an IPv4 or IPv6 address string is private, loopback, link-local,
 * CGNAT (100.64.0.0/10), ULA (fc00::/7), IPv4-mapped IPv6 (::ffff:0:0/96),
 * multicast, unspecified, or reserved.
 * @param {string} ipRaw
 * @returns {boolean}
 */
export function isPrivateOrReservedIp(ipRaw) {
  if (typeof ipRaw !== "string" || ipRaw.length === 0) return true;
  let ip = ipRaw.trim().toLowerCase();
  if (ip.startsWith("[") && ip.endsWith("]")) {
    ip = ip.slice(1, -1);
  }
  if (ip.includes("%")) return true; // zone ID

  const v4 = parseIpv4Octets(ip);
  if (v4) {
    const [a, b] = v4;
    if (a === 0) return true; // 0.0.0.0/8 unspecified
    if (a === 10) return true; // 10.0.0.0/8 RFC1918
    if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
    if (a === 127) return true; // 127.0.0.0/8 loopback
    if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC1918
    if (a === 192 && b === 0 && v4[2] === 0) return true; // 192.0.0.0/24 IETF protocol
    if (a === 192 && b === 0 && v4[2] === 2) return true; // 192.0.2.0/24 TEST-NET-1
    if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC1918
    if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmark
    if (a === 198 && b === 51 && v4[2] === 100) return true; // TEST-NET-2
    if (a === 203 && b === 0 && v4[2] === 113) return true; // TEST-NET-3
    if (a >= 224) return true; // multicast (224+) & reserved (240+) & broadcast
    return false;
  }

  // IPv6 checks
  if (ip.includes(":")) {
    if (ip === "::" || ip === "::1" || ip === "0:0:0:0:0:0:0:0" || ip === "0:0:0:0:0:0:0:1") {
      return true;
    }
    // IPv4-mapped IPv6 (::ffff:a.b.c.d or ::ffff:xxxx:xxxx)
    if (ip.startsWith("::ffff:") || ip.startsWith("0:0:0:0:0:ffff:")) {
      return true;
    }
    // 6to4 (2002::/16) and Teredo (2001:0000::/32) can tunnel private IPv4
    if (ip.startsWith("2002:") || ip.startsWith("2001:0:") || ip.startsWith("2001:0000:")) {
      return true;
    }
    // ULA fc00::/7 (fc.. or fd..)
    if (ip.startsWith("fc") || ip.startsWith("fd")) return true;
    // Link-local fe80::/10 (fe80..febf)
    if (/^fe[89ab][0-9a-f]:/.test(ip)) return true;
    // Multicast ff00::/8
    if (ip.startsWith("ff")) return true;
    // Documentation 2001:db8::/32
    if (ip.startsWith("2001:db8:") || ip.startsWith("2001:0db8:")) return true;
    return false;
  }

  // Any obfuscated integer/octal/hex IP representation is treated as blocked
  if (OBFUSCATED_IP_RE.test(ip)) return true;
  return true;
}

function validatePublicDnsHost(host) {
  if (!host || host.length > 253 || !isAscii(host)) {
    throw new Error(`Invalid hostname: "${host}"`);
  }
  const lower = host.toLowerCase();
  if (lower !== host) {
    throw new Error(`Hostname must be lowercase canonical ASCII: "${host}"`);
  }
  if (host.startsWith(".") || host.endsWith(".") || host.includes("..")) {
    throw new Error(`Malformed hostname dots: "${host}"`);
  }
  if (host.includes(":") || host.includes("[") || host.includes("]")) {
    throw new Error(`Raw IPv6 literal rejected: "${host}"`);
  }
  if (IPV4_DOTTED_RE.test(host) || OBFUSCATED_IP_RE.test(host)) {
    throw new Error(`Raw IP literal rejected: "${host}"`);
  }
  if (BLOCKED_HOST_EXACT.has(host)) {
    throw new Error(`Non-public hostname rejected: "${host}"`);
  }
  for (const suffix of BLOCKED_HOST_SUFFIXES) {
    if (host.endsWith(suffix)) {
      throw new Error(`Non-public TLD rejected: "${host}"`);
    }
  }
  const labels = host.split(".");
  if (labels.length < 2) {
    throw new Error(`Single-label hostname rejected: "${host}"`);
  }
  for (const label of labels) {
    if (!DNS_LABEL_RE.test(label)) {
      throw new Error(`Invalid DNS label "${label}" in host "${host}"`);
    }
  }
  const tld = labels[labels.length - 1];
  if (!TLD_RE.test(tld)) {
    throw new Error(`Invalid public TLD "${tld}" in host "${host}"`);
  }
}

/**
 * Strictly parse and validate a canonical merchant or indexer origin URL:
 * - `https://<public-host>[:<port>]`
 * - or `http://<56-char-v3-stem>.onion:<port>` when `options.allowOnion === true`
 *
 * Rejects userinfo, query strings, fragments, paths, raw IPs, private hosts,
 * localhost, non-public TLDs, and control characters.
 *
 * @param {string} originStr
 * @param {{ allowOnion?: boolean }} [options]
 * @returns {{ origin: string, scheme: "https" | "http", host: string, port: number | null, isOnion: boolean }}
 */
export function validateOriginUrl(originStr, options = {}) {
  const { allowOnion = false } = options;
  if (typeof originStr !== "string" || originStr.length === 0 || originStr.length > 512) {
    throw new Error("Origin URL must be a non-empty string (<= 512 chars)");
  }
  if (!isAscii(originStr) || hasControlChars(originStr) || /\s/.test(originStr)) {
    throw new Error("Origin URL must be printable ASCII without whitespace or control chars");
  }
  if (originStr.includes("?") || originStr.includes("#") || originStr.includes("\\")) {
    throw new Error("Origin URL must not contain query, fragment, or backslash");
  }

  let scheme;
  let rest;
  if (originStr.startsWith("https://")) {
    scheme = "https";
    rest = originStr.slice("https://".length);
  } else if (originStr.startsWith("http://")) {
    scheme = "http";
    rest = originStr.slice("http://".length);
  } else {
    throw new Error(`Unsupported origin scheme (only https:// allowed): "${originStr}"`);
  }

  if (rest.includes("/") || rest.includes("@")) {
    throw new Error("Origin URL must not contain path segments or userinfo (@)");
  }
  if (rest.startsWith("[") || rest.includes("[") || rest.includes("]")) {
    throw new Error("Raw IPv6 literal rejected in origin URL");
  }

  let host = rest;
  let port = null;
  const colonIdx = rest.indexOf(":");
  if (colonIdx !== -1) {
    if (rest.indexOf(":", colonIdx + 1) !== -1) {
      throw new Error("Malformed host:port in origin URL");
    }
    host = rest.slice(0, colonIdx);
    const portStr = rest.slice(colonIdx + 1);
    if (!PORT_RE.test(portStr)) {
      throw new Error(`Invalid port "${portStr}" (expected canonical decimal 1..65535)`);
    }
    port = Number(portStr);
    if (port < 1 || port > 65535) {
      throw new Error(`Port out of range 1..65535: ${port}`);
    }
  }

  if (host.endsWith(".onion")) {
    if (!allowOnion) {
      throw new Error("Onion origins are disabled (pass allowOnion: true to permit Tor v3 origins)");
    }
    if (scheme !== "http") {
      throw new Error("Tor v3 onion origins must use http://<stem>.onion:<port>");
    }
    if (!ONION_HOST_RE.test(host)) {
      throw new Error("Invalid Tor v3 onion hostname (expected 56-char lowercase base32 stem)");
    }
    if (port === null) {
      throw new Error("Tor v3 onion origin requires an explicit port");
    }
    return { origin: `${scheme}://${host}:${port}`, scheme, host, port, isOnion: true };
  }

  if (scheme !== "https") {
    throw new Error("Clearnet origins MUST use https:// (plaintext http:// rejected)");
  }
  validatePublicDnsHost(host);

  // Reject redundant default port :443 for canonicality? Keep explicit port if valid, normalize string.
  const canonicalOrigin = port !== null ? `https://${host}:${port}` : `https://${host}`;
  return { origin: canonicalOrigin, scheme: "https", host, port, isOnion: false };
}

/**
 * Strictly validate a full catalog fetch URL (`<origin>/.well-known/mastercoin-catalog.json`
 * or `<origin>/.well-known/mastercoin-catalog/<shard>.json`).
 *
 * @param {string} urlStr
 * @param {{ allowOnion?: boolean }} [options]
 * @returns {{ url: string, origin: string, path: string, isOnion: boolean }}
 */
export function validateCatalogUrl(urlStr, options = {}) {
  if (typeof urlStr !== "string" || urlStr.length === 0 || urlStr.length > 1024) {
    throw new Error("Catalog URL must be a non-empty string (<= 1024 chars)");
  }
  if (!isAscii(urlStr) || hasControlChars(urlStr) || /\s/.test(urlStr)) {
    throw new Error("Catalog URL must be printable ASCII without whitespace or control chars");
  }
  if (urlStr.includes("?") || urlStr.includes("#") || urlStr.includes("\\")) {
    throw new Error("Catalog URL must not contain query, fragment, or backslash");
  }

  const schemeEnd = urlStr.indexOf("://");
  if (schemeEnd === -1) {
    throw new Error("Catalog URL missing scheme");
  }
  const pathStart = urlStr.indexOf("/", schemeEnd + 3);
  if (pathStart === -1) {
    throw new Error("Catalog URL missing /.well-known/mastercoin-catalog.json path");
  }

  const originPart = urlStr.slice(0, pathStart);
  const pathPart = urlStr.slice(pathStart);

  const parsedOrigin = validateOriginUrl(originPart, options);

  const lowerPath = pathPart.toLowerCase();
  if (
    pathPart.includes("..") ||
    pathPart.includes("//") ||
    lowerPath.includes("%2e") ||
    lowerPath.includes("%2f") ||
    lowerPath.includes("%5c") ||
    lowerPath.includes("%00")
  ) {
    throw new Error(`Path traversal rejected in catalog URL: "${pathPart}"`);
  }

  if (
    pathPart !== "/.well-known/mastercoin-catalog.json" &&
    !CATALOG_SUBPATH_RE.test(pathPart)
  ) {
    throw new Error(
      `Catalog path must be /.well-known/mastercoin-catalog.json or /.well-known/mastercoin-catalog/<shard>.json (got "${pathPart}")`,
    );
  }

  return {
    url: `${parsedOrigin.origin}${pathPart}`,
    origin: parsedOrigin.origin,
    path: pathPart,
    isOnion: parsedOrigin.isOnion,
  };
}

/**
 * Validate a redirect target against SSRF rules: rejects ANY cross-origin redirect,
 * HTTPS-to-HTTP downgrade, clearnet/onion switch, or non-canonical catalog path.
 *
 * @param {string} fromUrl
 * @param {string} toUrl
 * @param {{ allowOnion?: boolean, allowSameOriginRedirect?: boolean }} [options]
 */
export function validateRedirectTarget(fromUrl, toUrl, options = {}) {
  const { allowSameOriginRedirect = false } = options;
  if (!allowSameOriginRedirect) {
    throw new Error("HTTP redirects are rejected by SSRF policy");
  }
  const src = validateCatalogUrl(fromUrl, options);
  const dst = validateCatalogUrl(toUrl, options);
  if (src.origin !== dst.origin) {
    throw new Error(`Cross-origin redirect rejected: ${src.origin} -> ${dst.origin}`);
  }
  return dst;
}
