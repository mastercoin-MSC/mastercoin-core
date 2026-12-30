#!/usr/bin/env python3
"""Merchant .well-known/mastercoin-catalog.json crawler / validator.

Python 3 stdlib only. Strict SSRF guard (no redirects, DNS resolution +
IP pinning, strict public DNS labels, no userinfo/traversal), canonical
manifest bounds, GS1 Mod-10 GTIN-14 shard routing, ZIP-3 / geohash
validation, RFC 9162 domain-separated Merkle tree, and origin-bound
monotonic revision tracking.
"""
from __future__ import annotations

import hashlib
import http.client
import ipaddress
import json
import math
import re
import socket
import urllib.error
import urllib.parse
import urllib.request

MAX_MANIFEST_BYTES = 262_144
MAX_ITEMS = 10_000
MAX_JSON_DEPTH = 16
MAX_STRING_LEN = 4_096
MAX_JSON_NODES = 200_000
I64_MAX = 9_223_372_036_854_775_807

GTIN_SHARD_PREFIX = b"Mastercoin/GtinShard/v1\0"

_ZIP3_RE = re.compile(r"\A[0-9]{3}\Z", re.ASCII)
_GEOHASH_RE = re.compile(r"\A[0-9bcdefghjkmnpqrstuvwxyz]{3,6}\Z", re.ASCII)
_ONION_RE = re.compile(r"\A[a-z2-7]{56}\.onion\Z", re.ASCII)
_PUBKEY_RE = re.compile(r"\A[0-9a-f]{64,130}\Z", re.ASCII)
_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z", re.ASCII)
_GTIN14_RE = re.compile(r"\A[0-9]{14}\Z", re.ASCII)
_DNS_LABEL_RE = re.compile(r"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z", re.ASCII)
_TLD_RE = re.compile(r"\A[a-z]{2,63}\Z", re.ASCII)
_PORT_RE = re.compile(r"\A[1-9][0-9]{0,4}\Z", re.ASCII)
_CATALOG_SUBPATH_RE = re.compile(
    r"\A/\.well-known/mastercoin-catalog/[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.json\Z",
    re.ASCII,
)

_BLOCKED_HOST_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".lan",
    ".home",
    ".home.arpa",
    ".intranet",
)

_ALLOWED_TOP_LEVEL_KEYS = frozenset({
    "version",
    "merchant_pubkey",
    "revision",
    "item_count",
    "published_at_unix",
    "expires_at_unix",
    "merkle_root",
    "items",
    "catalog_url",
    "name",
})


class ManifestError(ValueError):
    pass


class SsrfError(ManifestError):
    pass


def _reject_constant(x):
    raise ManifestError(f"non-finite constant {x!r} rejected")


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _check_control_chars(s, err_cls=ManifestError):
    for ch in s:
        o = ord(ch)
        if o < 0x20 or o == 0x7F:
            raise err_cls("control character in string")


def _validate_structure(obj, max_depth=MAX_JSON_DEPTH, max_str_len=MAX_STRING_LEN,
                        max_nodes=MAX_JSON_NODES):
    """Iterative deep validator: depth cap, string bounds/control chars, finite floats.

    Legitimate booleans inside metadata/items are permitted; numeric fields are
    explicitly checked via `_is_int()` where integers are required.
    """
    stack = [(obj, 0)]
    nodes = 0
    while stack:
        cur, depth = stack.pop()
        if depth > max_depth:
            raise ManifestError("json nesting depth exceeded")
        nodes += 1
        if nodes > max_nodes:
            raise ManifestError("json node budget exceeded")
        if isinstance(cur, str):
            if len(cur) > max_str_len:
                raise ManifestError("string exceeds maximum length")
            _check_control_chars(cur, ManifestError)
        elif isinstance(cur, float):
            if not math.isfinite(cur):
                raise ManifestError("non-finite number")
        elif isinstance(cur, dict):
            for k, v in cur.items():
                if not isinstance(k, str):
                    raise ManifestError("object key must be string")
                if len(k) > max_str_len:
                    raise ManifestError("key exceeds maximum length")
                _check_control_chars(k, ManifestError)
                stack.append((v, depth + 1))
        elif isinstance(cur, list):
            for v in cur:
                stack.append((v, depth + 1))
        elif cur is None or isinstance(cur, (bool, int)):
            continue
        else:
            raise ManifestError(f"unsupported value type: {type(cur).__name__}")


def _is_cgnat(ip):
    return (
        isinstance(ip, ipaddress.IPv4Address)
        and ipaddress.IPv4Address("100.64.0.0") <= ip <= ipaddress.IPv4Address("100.127.255.255")
    )


def _is_blocked_ip(ip):
    """Return True if IP is private, loopback, link-local, CGNAT, ULA, multicast,
    reserved, unspecified, non-global, or wraps a blocked IPv4 address."""
    if isinstance(ip, str):
        if "%" in ip:
            return True
        ip = ipaddress.ip_address(ip)
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None and _is_blocked_ip(ip.ipv4_mapped):
            return True
        if ip.sixtofour is not None and _is_blocked_ip(ip.sixtofour):
            return True
        if ip.teredo is not None:
            server_ip, client_ip = ip.teredo
            if _is_blocked_ip(server_ip) or _is_blocked_ip(client_ip):
                return True
        return (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
            or not ip.is_global
        )
    if isinstance(ip, ipaddress.IPv4Address):
        if _is_cgnat(ip):
            return True
        return (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
            or not ip.is_global
        )
    return True


def _parse_netloc_strict(netloc):
    """Parse netloc into (raw_host, port_int_or_None, is_bracketed_ipv6).

    Rejects userinfo (`@`), empty/non-canonical/leading-zero ports, and malformed brackets.
    """
    if not netloc or "@" in netloc:
        raise SsrfError("userinfo or empty netloc rejected")
    if netloc.startswith("["):
        if "]" not in netloc:
            raise SsrfError("malformed IPv6 netloc")
        raw_host, rest = netloc[1:].split("]", 1)
        if not raw_host:
            raise SsrfError("empty IPv6 host")
        if rest == "":
            raw_port = None
        elif rest.startswith(":"):
            raw_port = rest[1:]
            if not raw_port:
                raise SsrfError("empty port rejected")
        else:
            raise SsrfError("malformed IPv6 netloc suffix")
        is_bracketed = True
    else:
        if "[" in netloc or "]" in netloc:
            raise SsrfError("unexpected bracket in netloc")
        colon_count = netloc.count(":")
        if colon_count > 1:
            raise SsrfError("malformed netloc")
        if colon_count == 1:
            raw_host, raw_port = netloc.split(":", 1)
            if not raw_port:
                raise SsrfError("empty port rejected")
        else:
            raw_host, raw_port = netloc, None
        is_bracketed = False

    if not raw_host or len(raw_host) > 253 or not raw_host.isascii():
        raise SsrfError("invalid host")

    port_num = None
    if raw_port is not None:
        if not _PORT_RE.fullmatch(raw_port):
            raise SsrfError("port must be canonical decimal 1..65535 without leading zeros")
        port_num = int(raw_port)
        if not (1 <= port_num <= 65535):
            raise SsrfError("port out of range 1..65535")

    return raw_host, port_num, is_bracketed


def _validate_catalog_path(path):
    if not isinstance(path, str) or not path or not path.isascii():
        raise SsrfError("invalid catalog path")
    _check_control_chars(path, SsrfError)
    lower_path = path.lower()
    if (
        ".." in path
        or "//" in path
        or "\\" in path
        or "%2e" in lower_path
        or "%2f" in lower_path
        or "%5c" in lower_path
        or "%00" in lower_path
    ):
        raise SsrfError("path traversal rejected")
    if path == "/.well-known/mastercoin-catalog.json":
        return path
    if _CATALOG_SUBPATH_RE.fullmatch(path) and ".." not in path:
        return path
    raise SsrfError(
        "path must be /.well-known/mastercoin-catalog.json or /.well-known/mastercoin-catalog/<name>.json"
    )


def _validate_host_and_scheme(scheme, raw_host, port_num, is_bracketed, allow_loopback_for_tests=False):
    host_l = raw_host.lower()

    # Tor v3 onion host
    if host_l.endswith(".onion"):
        if is_bracketed or raw_host != host_l or not _ONION_RE.fullmatch(raw_host):
            raise SsrfError("invalid Tor v3 onion host (56 lowercase base32 chars required)")
        if scheme not in ("http", "https"):
            raise SsrfError("onion scheme must be http or https")
        if port_num is None:
            raise SsrfError("explicit canonical port required for .onion")
        return

    # Raw IP literal check (IPv4 or IPv6)
    ip = None
    try:
        ip = ipaddress.ip_address(raw_host)
    except ValueError:
        ip = None

    if ip is not None:
        if allow_loopback_for_tests and ip.is_loopback and scheme in ("http", "https"):
            return
        raise SsrfError("raw IP literal rejected")

    if is_bracketed:
        raise SsrfError("bracketed non-IP host rejected")

    # Clearnet: https only
    if scheme != "https":
        raise SsrfError("only https:// clearnet allowed")

    # Strict lowercase public DNS labels + alphabetic TLD (blocks hex/octal/decimal/short IPv4)
    if raw_host != host_l:
        raise SsrfError("hostname must be lowercase")
    if raw_host == "localhost" or raw_host.endswith(_BLOCKED_HOST_SUFFIXES):
        raise SsrfError("local/internal hostname rejected")
    labels = raw_host.split(".")
    if len(labels) < 2:
        raise SsrfError("hostname must be FQDN")
    for label in labels:
        if not _DNS_LABEL_RE.fullmatch(label):
            raise SsrfError("invalid DNS label")
    if not _TLD_RE.fullmatch(labels[-1]):
        raise SsrfError("TLD label must be alphabetic [a-z]{2,63}")


def validate_url(url, allow_loopback_for_tests=False):
    """Return url if allowed, else raise SsrfError.

    Allowed:
    - https:// strict lowercase public DNS FQDN (no raw/alt IP literals, no local suffixes),
      with optional canonical explicit port (1..65535), or
    - 56-char lowercase base32 Tor v3 <label>.onion:<port> (http/https, explicit port required).
    - Raw loopback IP literals ONLY when allow_loopback_for_tests=True.
    - No userinfo (`@`), no params/query/fragment, no path traversal, and path must be
      `/.well-known/mastercoin-catalog.json` or `/.well-known/mastercoin-catalog/<name>.json`.
    """
    if not isinstance(url, str) or not url or len(url) > 2048 or not url.isascii():
        raise SsrfError("invalid url")
    _check_control_chars(url, SsrfError)
    if any(ch.isspace() for ch in url) or "\\" in url:
        raise SsrfError("whitespace or backslash in url rejected")

    try:
        parsed = urllib.parse.urlparse(url)
    except ValueError as exc:
        raise SsrfError(f"malformed url: {exc}") from exc

    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise SsrfError("credentials/userinfo in url rejected")
    if parsed.params or parsed.query or parsed.fragment:
        raise SsrfError("url params, query, and fragment rejected")

    # Catch urlparse port ValueError cleanly
    try:
        parsed_port = parsed.port
    except ValueError as exc:
        raise SsrfError(f"invalid port: {exc}") from exc

    raw_host, port_num, is_bracketed = _parse_netloc_strict(parsed.netloc)
    if parsed_port != port_num:
        raise SsrfError("port parse mismatch")

    _validate_host_and_scheme(
        parsed.scheme,
        raw_host,
        port_num,
        is_bracketed,
        allow_loopback_for_tests=allow_loopback_for_tests,
    )
    _validate_catalog_path(parsed.path)
    return url


def canonical_origin(url_or_origin, allow_loopback_for_tests=False):
    """Return canonical origin string `scheme://host[:port]` for a validated catalog URL or origin."""
    if not isinstance(url_or_origin, str) or not url_or_origin or len(url_or_origin) > 2048 or not url_or_origin.isascii():
        raise SsrfError("invalid origin")
    _check_control_chars(url_or_origin, SsrfError)
    if any(ch.isspace() for ch in url_or_origin) or "\\" in url_or_origin:
        raise SsrfError("invalid origin")

    try:
        parsed = urllib.parse.urlparse(url_or_origin)
    except ValueError as exc:
        raise SsrfError(f"malformed origin: {exc}") from exc

    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise SsrfError("userinfo in origin rejected")
    if parsed.params or parsed.query or parsed.fragment:
        raise SsrfError("origin params/query/fragment rejected")

    try:
        parsed_port = parsed.port
    except ValueError as exc:
        raise SsrfError(f"invalid port: {exc}") from exc

    raw_host, port_num, is_bracketed = _parse_netloc_strict(parsed.netloc)
    if parsed_port != port_num:
        raise SsrfError("port parse mismatch")

    _validate_host_and_scheme(
        parsed.scheme,
        raw_host,
        port_num,
        is_bracketed,
        allow_loopback_for_tests=allow_loopback_for_tests,
    )
    if parsed.path not in ("", "/"):
        _validate_catalog_path(parsed.path)

    scheme = parsed.scheme.lower()
    host_l = raw_host.lower()
    host_fmt = f"[{host_l}]" if is_bracketed else host_l
    if host_l.endswith(".onion"):
        return f"{scheme}://{host_fmt}:{port_num}"
    default_port = 443 if scheme == "https" else 80
    if port_num is None or port_num == default_port:
        return f"{scheme}://{host_fmt}"
    return f"{scheme}://{host_fmt}:{port_num}"


def resolve_and_validate_host(host, port, allow_loopback_for_tests=False, resolver=None):
    """Resolve host via `resolver` (default `socket.getaddrinfo`) and validate ALL IPs.

    Returns a non-empty deduplicated list of `(family, socktype, proto, sockaddr)` tuples
    for pinned connection without a second DNS lookup.
    """
    resolve_fn = resolver if resolver is not None else socket.getaddrinfo
    try:
        infos = resolve_fn(host, port)
    except SsrfError:
        raise
    except OSError as exc:
        raise SsrfError(f"DNS resolution failed: {exc}") from exc

    if not infos:
        raise SsrfError("DNS resolution returned no addresses")

    validated = []
    seen = set()
    for info in infos:
        if not isinstance(info, (tuple, list)) or len(info) < 5:
            raise SsrfError("malformed resolver entry")
        family, socktype, proto, _canon, sockaddr = info[:5]
        if socktype not in (0, socket.SOCK_STREAM):
            continue
        if not isinstance(sockaddr, (tuple, list)) or len(sockaddr) < 2:
            raise SsrfError("malformed sockaddr in resolver entry")
        ip_str = sockaddr[0]
        if not isinstance(ip_str, str) or "%" in ip_str:
            raise SsrfError("scoped or invalid resolved IP rejected")
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError as exc:
            raise SsrfError(f"invalid resolved IP {ip_str!r}") from exc

        if allow_loopback_for_tests and ip.is_loopback:
            pass
        elif _is_blocked_ip(ip):
            raise SsrfError(f"resolved IP blocked: {ip}")

        key = (family, str(ip), int(sockaddr[1]))
        if key not in seen:
            seen.add(key)
            validated.append((family, socket.SOCK_STREAM, proto, tuple(sockaddr)))

    if not validated:
        raise SsrfError("DNS resolution returned no stream addresses")
    return validated


# Compatibility aliases
validate_host_url = validate_url
is_allowed_url = lambda u, **kw: bool(_try_url(u, **kw))  # noqa: E731


def _try_url(u, **kw):
    try:
        validate_url(u, **kw)
        return True
    except Exception:
        return False


def validate_gtin14(gtin):
    if not isinstance(gtin, str) or not _GTIN14_RE.fullmatch(gtin):
        raise ManifestError("gtin14 must be 14 ASCII digits")
    if gtin == "0" * 14:
        raise ManifestError("all-zero gtin14 rejected")
    total = sum(int(gtin[i]) * (3 if i % 2 == 0 else 1) for i in range(13))
    expected_check = (10 - (total % 10)) % 10
    if expected_check != int(gtin[13]):
        raise ManifestError("invalid gtin14 GS1 Mod-10 check digit")
    return gtin


def gtin_shard_bucket(gtin14):
    validate_gtin14(gtin14)
    return hashlib.sha256(GTIN_SHARD_PREFIX + gtin14.encode("ascii")).digest()[0]


compute_gtin_shard = gtin_shard_bucket
gtin_shard = gtin_shard_bucket


def validate_zip3(zip3):
    if not isinstance(zip3, str) or not zip3.isascii() or not _ZIP3_RE.fullmatch(zip3):
        raise ManifestError("zip3 must be strict ASCII [0-9]{3}")
    return zip3


def validate_geohash(geohash):
    if not isinstance(geohash, str) or not geohash.isascii() or not _GEOHASH_RE.fullmatch(geohash):
        raise ManifestError("geohash must be lowercase base32, 3..=6 chars")
    return geohash


def _canonical_json(obj):
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def _rfc9162_split(count):
    """RFC 9162 §2.1 left-subtree split size: largest power of 2 strictly less than count."""
    if count <= 1:
        return 0
    return 1 << ((count - 1).bit_length() - 1)


def merkle_leaf(item):
    """RFC 9162 §2.1 domain-separated leaf hash: SHA256(0x00 || canonical_bytes)."""
    if isinstance(item, (bytes, bytearray)):
        data = bytes(item)
    elif isinstance(item, str):
        data = item.encode("utf-8")
    else:
        data = _canonical_json(item)
    return hashlib.sha256(b"\x00" + data).digest()


def _merkle_node(left, right):
    """RFC 9162 §2.1 domain-separated internal node hash: SHA256(0x01 || left || right)."""
    return hashlib.sha256(b"\x01" + left + right).digest()


def _mth(leaves):
    n = len(leaves)
    if n == 1:
        return leaves[0]
    k = _rfc9162_split(n)
    return _merkle_node(_mth(leaves[:k]), _mth(leaves[k:]))


def compute_merkle_root(items):
    if not isinstance(items, (list, tuple)) or len(items) == 0:
        raise ManifestError("items required for merkle root")
    if len(items) > MAX_ITEMS:
        raise ManifestError("too many items for merkle root")
    leaves = [merkle_leaf(i) for i in items]
    return _mth(leaves).hex()


def verify_merkle_root(items, expected_hex):
    if not isinstance(expected_hex, str) or not _HEX64_RE.fullmatch(expected_hex):
        raise ManifestError("merkle_root must be 64 lowercase hex")
    return compute_merkle_root(items) == expected_hex


class RevisionTracker:
    """Monotonic revision per merchant_pubkey plus origin-to-merchant binding."""

    def __init__(self):
        self._seen = {}
        self._origin_owners = {}

    def check_and_record(self, merchant_pubkey, revision, origin=None, allow_loopback_for_tests=False):
        if not isinstance(merchant_pubkey, str) or not _PUBKEY_RE.fullmatch(merchant_pubkey):
            raise ManifestError("merchant_pubkey must be lowercase hex")
        if not _is_int(revision) or revision < 1 or revision > I64_MAX:
            raise ManifestError("revision >= 1 required")
        norm_origin = None
        if origin is not None:
            norm_origin = canonical_origin(origin, allow_loopback_for_tests=allow_loopback_for_tests)
            owner = self._origin_owners.get(norm_origin)
            if owner is not None and owner != merchant_pubkey:
                raise ManifestError(f"origin {norm_origin} already bound to another merchant_pubkey")
        prev = self._seen.get(merchant_pubkey, 0)
        if merchant_pubkey in self._seen and revision <= prev:
            raise ManifestError("revision not monotonic")
        self._seen[merchant_pubkey] = revision
        if norm_origin is not None:
            self._origin_owners[norm_origin] = merchant_pubkey
        return revision

    def last(self, merchant_pubkey):
        return self._seen.get(merchant_pubkey)

    def owner_of(self, origin, allow_loopback_for_tests=False):
        norm = canonical_origin(origin, allow_loopback_for_tests=allow_loopback_for_tests)
        return self._origin_owners.get(norm)


def parse_manifest_bytes(data, tracker=None, source_url=None, allow_loopback_for_tests=False):
    if isinstance(data, str):
        data = data.encode("utf-8")
    if not isinstance(data, (bytes, bytearray)):
        raise ManifestError("manifest must be bytes")
    if len(data) > MAX_MANIFEST_BYTES:
        raise ManifestError("manifest exceeds MAX_MANIFEST_BYTES")
    if len(data) == 0:
        raise ManifestError("empty manifest")
    try:
        text = bytes(data).decode("utf-8")
    except UnicodeDecodeError as e:
        raise ManifestError("manifest not utf-8") from e
    try:
        obj = json.loads(text, parse_constant=_reject_constant)
    except ManifestError:
        raise
    except RecursionError as e:
        raise ManifestError("json nesting depth exceeded") from e
    except Exception as e:
        raise ManifestError(f"invalid json: {e}") from e
    return validate_manifest(
        obj,
        tracker=tracker,
        source_url=source_url,
        allow_loopback_for_tests=allow_loopback_for_tests,
    )


def parse_manifest(text, tracker=None, source_url=None, allow_loopback_for_tests=False):
    if isinstance(text, (bytes, bytearray)):
        return parse_manifest_bytes(
            bytes(text),
            tracker=tracker,
            source_url=source_url,
            allow_loopback_for_tests=allow_loopback_for_tests,
        )
    return parse_manifest_bytes(
        str(text).encode("utf-8"),
        tracker=tracker,
        source_url=source_url,
        allow_loopback_for_tests=allow_loopback_for_tests,
    )


def validate_manifest(obj, tracker=None, source_url=None, allow_loopback_for_tests=False):
    if not isinstance(obj, dict):
        raise ManifestError("manifest must be object")
    _validate_structure(obj)
    if set(obj.keys()) - _ALLOWED_TOP_LEVEL_KEYS:
        raise ManifestError("unknown manifest field")
    if not _is_int(obj.get("version")) or obj["version"] != 1:
        raise ManifestError("version == 1 required")
    pub = obj.get("merchant_pubkey")
    if not isinstance(pub, str) or not _PUBKEY_RE.fullmatch(pub):
        raise ManifestError("merchant_pubkey must be lowercase hex")
    if not _is_int(obj.get("revision")) or not (1 <= obj["revision"] <= I64_MAX):
        raise ManifestError("revision >= 1 required")
    if not _is_int(obj.get("item_count")) or not (1 <= obj["item_count"] <= MAX_ITEMS):
        raise ManifestError("1 <= item_count <= 10000 required")
    for f in ("published_at_unix", "expires_at_unix"):
        if not _is_int(obj.get(f)) or not (0 <= obj[f] <= I64_MAX):
            raise ManifestError(f"{f} must be non-negative int")
    if not obj["expires_at_unix"] > obj["published_at_unix"]:
        raise ManifestError("expires_at_unix > published_at_unix required")
    root = obj.get("merkle_root")
    if not isinstance(root, str) or not _HEX64_RE.fullmatch(root):
        raise ManifestError("merkle_root must be 64 lowercase hex")
    if "name" in obj and obj["name"] is not None:
        if not isinstance(obj["name"], str) or len(obj["name"]) > 256:
            raise ManifestError("name must be string <= 256 chars")
    items = obj.get("items")
    if items is not None:
        if not isinstance(items, list):
            raise ManifestError("items must be list")
        if len(items) > MAX_ITEMS:
            raise ManifestError("too many items")
        if len(items) != obj["item_count"]:
            raise ManifestError("item_count mismatch with items")
        for it in items:
            if isinstance(it, dict):
                if "gtin14" in it and it["gtin14"] is not None:
                    validate_gtin14(it["gtin14"])
                if "zip3" in it and it["zip3"] is not None:
                    validate_zip3(it["zip3"])
                if "geohash" in it and it["geohash"] is not None:
                    validate_geohash(it["geohash"])
                if "price_atomic" in it and it["price_atomic"] is not None:
                    if not _is_int(it["price_atomic"]) or not (1 <= it["price_atomic"] <= I64_MAX):
                        raise ManifestError("item price_atomic must be int 1..=i64::MAX")
                if "revision" in it and it["revision"] is not None:
                    if not _is_int(it["revision"]) or not (1 <= it["revision"] <= I64_MAX):
                        raise ManifestError("item revision must be int >= 1")
        if not verify_merkle_root(items, root):
            raise ManifestError("merkle root mismatch")

    catalog_origin = None
    url = obj.get("catalog_url")
    if url is not None:
        validate_url(url, allow_loopback_for_tests=allow_loopback_for_tests)
        catalog_origin = canonical_origin(url, allow_loopback_for_tests=allow_loopback_for_tests)

    source_origin = None
    if source_url is not None:
        validate_url(source_url, allow_loopback_for_tests=allow_loopback_for_tests)
        source_origin = canonical_origin(source_url, allow_loopback_for_tests=allow_loopback_for_tests)

    if catalog_origin is not None and source_origin is not None and catalog_origin != source_origin:
        raise ManifestError("catalog_url origin does not match source_url origin")

    effective_origin = catalog_origin or source_origin
    if tracker is not None:
        tracker.check_and_record(
            pub,
            obj["revision"],
            origin=effective_origin,
            allow_loopback_for_tests=allow_loopback_for_tests,
        )
    return obj


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail-closed redirect blocker: raises SsrfError on every 3xx response."""

    def _reject(self, fp, code):
        if fp is not None:
            try:
                fp.close()
            except Exception:
                pass
        raise SsrfError(f"redirects disabled (HTTP {code})")

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self._reject(fp, code)

    def http_error_301(self, req, fp, code, msg, headers):
        self._reject(fp, code)

    http_error_302 = http_error_301
    http_error_303 = http_error_301
    http_error_307 = http_error_301
    http_error_308 = http_error_301


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host, port=None, timeout=socket._GLOBAL_DEFAULT_TIMEOUT,
                 source_address=None, blocksize=8192, pinned_addrs=None):
        super().__init__(
            host, port=port, timeout=timeout, source_address=source_address, blocksize=blocksize
        )
        self._pinned_addrs = list(pinned_addrs or [])

    def connect(self):
        if not self._pinned_addrs:
            raise SsrfError("no validated pinned addresses")
        last_err = None
        for family, socktype, proto, sockaddr in self._pinned_addrs:
            sock = None
            try:
                sock = socket.socket(family, socktype, proto)
                if self.timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                    sock.settimeout(self.timeout)
                if self.source_address:
                    sock.bind(self.source_address)
                sock.connect(sockaddr)
                self.sock = sock
                return
            except OSError as exc:
                last_err = exc
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
        raise last_err or SsrfError("failed to connect to pinned address")


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, port=None, *, timeout=socket._GLOBAL_DEFAULT_TIMEOUT,
                 source_address=None, context=None, blocksize=8192, pinned_addrs=None):
        super().__init__(
            host,
            port=port,
            timeout=timeout,
            source_address=source_address,
            context=context,
            blocksize=blocksize,
        )
        self._pinned_addrs = list(pinned_addrs or [])

    def connect(self):
        if not self._pinned_addrs:
            raise SsrfError("no validated pinned addresses")
        last_err = None
        for family, socktype, proto, sockaddr in self._pinned_addrs:
            sock = None
            try:
                sock = socket.socket(family, socktype, proto)
                if self.timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                    sock.settimeout(self.timeout)
                if self.source_address:
                    sock.bind(self.source_address)
                sock.connect(sockaddr)
                server_hostname = self._tunnel_host if self._tunnel_host else self.host
                self.sock = self._context.wrap_socket(sock, server_hostname=server_hostname)
                return
            except OSError as exc:
                last_err = exc
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
        raise last_err or SsrfError("failed to connect to pinned address")


class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, pinned_addrs):
        super().__init__()
        self._pinned_addrs = pinned_addrs

    def http_open(self, req):
        return self.do_open(
            lambda host, **kw: _PinnedHTTPConnection(host, pinned_addrs=self._pinned_addrs, **kw),
            req,
        )


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, pinned_addrs):
        super().__init__()
        self._pinned_addrs = pinned_addrs

    def https_open(self, req):
        return self.do_open(
            lambda host, **kw: _PinnedHTTPSConnection(host, pinned_addrs=self._pinned_addrs, **kw),
            req,
        )


def fetch_manifest(
    url,
    allow_loopback_for_tests=False,
    opener=None,
    timeout=10,
    resolver=None,
    tracker=None,
):
    """Fetch, SSRF-check (no redirects, DNS validation + IP pinning), and validate a manifest."""
    validate_url(url, allow_loopback_for_tests=allow_loopback_for_tests)
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    is_onion = host is not None and host.lower().endswith(".onion")

    pinned_addrs = None
    if not is_onion:
        pinned_addrs = resolve_and_validate_host(
            host,
            port,
            allow_loopback_for_tests=allow_loopback_for_tests,
            resolver=resolver,
        )
    elif opener is None:
        raise SsrfError("fetching .onion manifests requires an explicit Tor proxy opener")

    req = urllib.request.Request(url, headers={"Accept": "application/json"})

    if opener is not None:
        open_fn = opener.open if hasattr(opener, "open") else opener
    else:
        url_opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _NoRedirectHandler(),
            _PinnedHTTPHandler(pinned_addrs),
            _PinnedHTTPSHandler(pinned_addrs),
        )
        open_fn = url_opener.open

    try:
        with open_fn(req, timeout=timeout) as resp:
            status = getattr(resp, "status", None)
            if status is None and hasattr(resp, "getcode"):
                status = resp.getcode()
            if isinstance(status, int) and 300 <= status < 400:
                raise SsrfError(f"redirects disabled (HTTP {status})")
            data = resp.read(MAX_MANIFEST_BYTES + 1)
    except urllib.error.HTTPError as exc:
        try:
            exc.close()
        except Exception:
            pass
        if 300 <= exc.code < 400:
            raise SsrfError(f"redirects disabled (HTTP {exc.code})") from exc
        raise ManifestError(f"HTTP error {exc.code}") from exc

    return parse_manifest_bytes(
        data,
        tracker=tracker,
        source_url=url,
        allow_loopback_for_tests=allow_loopback_for_tests,
    )


__all__ = [
    "MAX_MANIFEST_BYTES",
    "MAX_ITEMS",
    "MAX_JSON_DEPTH",
    "MAX_STRING_LEN",
    "ManifestError",
    "SsrfError",
    "RevisionTracker",
    "validate_url",
    "validate_host_url",
    "is_allowed_url",
    "canonical_origin",
    "resolve_and_validate_host",
    "validate_gtin14",
    "gtin_shard_bucket",
    "compute_gtin_shard",
    "gtin_shard",
    "validate_zip3",
    "validate_geohash",
    "compute_merkle_root",
    "verify_merkle_root",
    "merkle_leaf",
    "parse_manifest",
    "parse_manifest_bytes",
    "validate_manifest",
    "fetch_manifest",
]
