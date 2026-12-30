#!/usr/bin/env python3
"""Merchant .well-known/mastercoin-catalog.json crawler / validator.

Python 3 stdlib only. Strict SSRF guard, canonical manifest bounds,
GTIN-14 shard routing, ZIP-3 / geohash validation and Merkle verify.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import re
import urllib.parse
import urllib.request

MAX_MANIFEST_BYTES = 262_144
MAX_ITEMS = 10_000
GTIN_SHARD_PREFIX = b"Mastercoin/GtinShard/v1\0"
_ZIP3_RE = re.compile(r"\A[0-9]{3}\Z")
_GEOHASH_RE = re.compile(r"\A[0-9bcdefghjkmnpqrstuvwxyz]{3,6}\Z")
_ONION_RE = re.compile(r"\A[a-z2-7]{56}\.onion\Z")
_PUBKEY_RE = re.compile(r"\A[0-9a-f]{64,130}\Z")
_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")


class ManifestError(ValueError):
    pass


class SsrfError(ManifestError):
    pass


def _reject_constant(x):
    raise ManifestError(f"non-finite constant {x!r} rejected")


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _check_strings(obj):
    if isinstance(obj, str):
        for ch in obj:
            o = ord(ch)
            if o < 0x20 or o == 0x7F:
                raise ManifestError("control character in string")
    elif isinstance(obj, dict):
        for k, v in obj.items():
            _check_strings(k)
            _check_strings(v)
    elif isinstance(obj, list):
        for v in obj:
            _check_strings(v)


def _check_numbers(obj):
    if isinstance(obj, bool):
        raise ManifestError("bool is not a number")
    if isinstance(obj, float):
        if not math.isfinite(obj):
            raise ManifestError("non-finite number")
    elif isinstance(obj, dict):
        for v in obj.values():
            _check_numbers(v)
    elif isinstance(obj, list):
        for v in obj:
            _check_numbers(v)


def _is_blocked_ip(ip):
    return (
        ip.is_private or ip.is_loopback or ip.is_link_local
        or ip.is_multicast or ip.is_reserved or ip.is_unspecified
    )


def _is_cgnat(ip):
    return ipaddress.IPv4Address("100.64.0.0") <= ip <= ipaddress.IPv4Address("100.127.255.255")


def validate_url(url, allow_loopback_for_tests=False):
    """Return url if allowed, else raise SsrfError.

    Allowed: https:// clearnet hostnames (not raw IP literals), or
    56-char lowercase base32 Tor v3 <label>.onion[:port] (http/https).
    Raw IP literals rejected unless allow_loopback_for_tests and the
    IP is exactly loopback (for local tests).
    """
    if not isinstance(url, str) or not url or len(url) > 2048:
        raise SsrfError("invalid url")
    _check_strings(url)
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in url):
        raise SsrfError("control character in url")
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname
    if not host:
        raise SsrfError("missing host")
    # hostname is lowercased by urlparse; recover raw case for strict checks
    raw_host = parsed.netloc.rsplit("@", 1)[-1]
    if raw_host.startswith("["):
        raw_host = raw_host[1:].split("]", 1)[0]
    else:
        raw_host = raw_host.split(":", 1)[0]
    host_l = host.lower()
    # userinfo / credentials are never allowed
    if parsed.username or parsed.password:
        raise SsrfError("credentials in url rejected")
    # Tor v3
    if host_l.endswith(".onion"):
        if raw_host != host_l or not _ONION_RE.match(raw_host):
            raise SsrfError("invalid Tor v3 onion host")
        if parsed.scheme not in ("http", "https"):
            raise SsrfError("onion scheme must be http/https")
        if parsed.port is not None and not (1 <= parsed.port <= 65535):
            raise SsrfError("invalid port")
        return url
    # Only https clearnet below
    if parsed.scheme != "https":
        raise SsrfError("only https:// clearnet allowed")
    # Raw IP literal?
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        if allow_loopback_for_tests and ip.is_loopback:
            return url
        raise SsrfError("raw IP literal rejected")
    # Hostname checks: reject obvious local names
    if host_l in ("localhost",) or host_l.endswith((".local", ".internal", ".lan", ".home")):
        raise SsrfError("local hostname rejected")
    if "." not in host_l:
        raise SsrfError("hostname must be FQDN")
    if not re.fullmatch(r"[a-z0-9.-]+", host_l):
        raise SsrfError("invalid hostname characters")
    if host_l.startswith(".") or host_l.endswith(".") or ".." in host_l:
        raise SsrfError("invalid hostname")
    return url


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
    if not isinstance(gtin, str) or not re.fullmatch(r"[0-9]{14}", gtin) or not gtin.isascii():
        raise ManifestError("gtin14 must be 14 ASCII digits")
    return gtin


def gtin_shard_bucket(gtin14):
    validate_gtin14(gtin14)
    return hashlib.sha256(GTIN_SHARD_PREFIX + gtin14.encode("ascii")).digest()[0]


compute_gtin_shard = gtin_shard_bucket
gtin_shard = gtin_shard_bucket


def validate_zip3(zip3):
    if not isinstance(zip3, str) or not zip3.isascii() or not _ZIP3_RE.match(zip3):
        raise ManifestError("zip3 must be strict ASCII [0-9]{3}")
    return zip3


def validate_geohash(geohash):
    if not isinstance(geohash, str) or not geohash.isascii() or not _GEOHASH_RE.match(geohash):
        raise ManifestError("geohash must be lowercase base32, 3..=6 chars")
    return geohash


def _canonical_json(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def merkle_leaf(item):
    if isinstance(item, (bytes, bytearray)):
        data = bytes(item)
    elif isinstance(item, str):
        data = item.encode("utf-8")
    else:
        data = _canonical_json(item)
    return hashlib.sha256(data).digest()


def compute_merkle_root(items):
    if not isinstance(items, (list, tuple)) or len(items) == 0:
        raise ManifestError("items required for merkle root")
    level = [merkle_leaf(i) for i in items]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            a = level[i]
            b = level[i + 1] if i + 1 < len(level) else level[i]
            nxt.append(hashlib.sha256(a + b).digest())
        level = nxt
    return level[0].hex()


def verify_merkle_root(items, expected_hex):
    if not isinstance(expected_hex, str) or not _HEX64_RE.match(expected_hex):
        raise ManifestError("merkle_root must be 64 lowercase hex")
    return compute_merkle_root(items) == expected_hex


class RevisionTracker:
    """Monotonic revision per merchant_pubkey (in-memory)."""

    def __init__(self):
        self._seen = {}

    def check_and_record(self, merchant_pubkey, revision):
        prev = self._seen.get(merchant_pubkey, 0)
        if revision <= prev and merchant_pubkey in self._seen:
            raise ManifestError("revision not monotonic")
        if revision < 1:
            raise ManifestError("revision >= 1 required")
        self._seen[merchant_pubkey] = revision
        return revision

    def last(self, merchant_pubkey):
        return self._seen.get(merchant_pubkey)


def parse_manifest_bytes(data, tracker=None):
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
    except Exception as e:
        raise ManifestError(f"invalid json: {e}") from e
    return validate_manifest(obj, tracker=tracker)


def parse_manifest(text, tracker=None):
    if isinstance(text, (bytes, bytearray)):
        return parse_manifest_bytes(bytes(text), tracker=tracker)
    return parse_manifest_bytes(str(text).encode("utf-8"), tracker=tracker)


def validate_manifest(obj, tracker=None):
    if not isinstance(obj, dict):
        raise ManifestError("manifest must be object")
    _check_strings(obj)
    _check_numbers(obj)
    if set(obj.keys()) - {"version", "merchant_pubkey", "revision", "item_count",
                           "published_at_unix", "expires_at_unix", "merkle_root", "items", "catalog_url", "name"}:
        # Unknown top-level keys rejected for strictness except common optional above
        raise ManifestError("unknown manifest field")
    if not _is_int(obj.get("version")) or obj["version"] != 1:
        raise ManifestError("version == 1 required")
    pub = obj.get("merchant_pubkey")
    if not isinstance(pub, str) or not _PUBKEY_RE.match(pub):
        raise ManifestError("merchant_pubkey must be lowercase hex")
    if not _is_int(obj.get("revision")) or obj["revision"] < 1:
        raise ManifestError("revision >= 1 required")
    if not _is_int(obj.get("item_count")) or not (1 <= obj["item_count"] <= MAX_ITEMS):
        raise ManifestError("1 <= item_count <= 10000 required")
    for f in ("published_at_unix", "expires_at_unix"):
        if not _is_int(obj.get(f)):
            raise ManifestError(f"{f} must be int")
    if not obj["expires_at_unix"] > obj["published_at_unix"]:
        raise ManifestError("expires_at_unix > published_at_unix required")
    root = obj.get("merkle_root")
    if not isinstance(root, str) or not _HEX64_RE.match(root):
        raise ManifestError("merkle_root must be 64 lowercase hex")
    items = obj.get("items")
    if items is not None:
        if not isinstance(items, list):
            raise ManifestError("items must be list")
        if len(items) > MAX_ITEMS:
            raise ManifestError("too many items")
        # item_count must match when items enumerated
        if len(items) != obj["item_count"]:
            raise ManifestError("item_count mismatch with items")
        for it in items:
            if isinstance(it, dict) and "gtin14" in it:
                validate_gtin14(it["gtin14"])
            if isinstance(it, dict) and "zip3" in it:
                validate_zip3(it["zip3"])
            if isinstance(it, dict) and "geohash" in it:
                validate_geohash(it["geohash"])
        if not verify_merkle_root(items, root):
            raise ManifestError("merkle root mismatch")
    url = obj.get("catalog_url")
    if url is not None:
        validate_url(url)
    if tracker is not None:
        tracker.check_and_record(pub, obj["revision"])
    return obj


def fetch_manifest(url, allow_loopback_for_tests=False, opener=None, timeout=10):
    validate_url(url, allow_loopback_for_tests=allow_loopback_for_tests)
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    open_fn = opener or urllib.request.urlopen
    with open_fn(req, timeout=timeout) as resp:
        data = resp.read(MAX_MANIFEST_BYTES + 1)
    return parse_manifest_bytes(data)


__all__ = [
    "MAX_MANIFEST_BYTES", "MAX_ITEMS", "ManifestError", "SsrfError",
    "RevisionTracker", "validate_url", "validate_host_url", "is_allowed_url",
    "validate_gtin14", "gtin_shard_bucket", "compute_gtin_shard", "gtin_shard",
    "validate_zip3", "validate_geohash", "compute_merkle_root", "verify_merkle_root",
    "merkle_leaf", "parse_manifest", "parse_manifest_bytes", "validate_manifest",
    "fetch_manifest",
]
