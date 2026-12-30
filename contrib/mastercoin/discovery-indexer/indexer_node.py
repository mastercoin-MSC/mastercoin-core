#!/usr/bin/env python3
"""Sharded HTTP/JSON Mastercoin Discovery Indexer (stdlib only).

Hardening (PR #989/#1002 lessons): strict Content-Length, no
Transfer-Encoding, bounded body/semaphore, RLock, allow_nan=False,
exact Content-Type, same-origin CSRF checks, admin-token auth.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    from catalog_crawler import (
        ManifestError, compute_merkle_root, gtin_shard_bucket,
        parse_manifest_bytes, validate_geohash, validate_gtin14,
        validate_manifest, validate_zip3,
    )
except ImportError:  # package / test import via relative path insertion
    from .catalog_crawler import (  # type: ignore
        ManifestError, compute_merkle_root, gtin_shard_bucket,
        parse_manifest_bytes, validate_geohash, validate_gtin14,
        validate_manifest, validate_zip3,
    )

MAX_BODY_BYTES = 65_536
MAX_UNVERIFIED_PER_SELLER = 3
MAX_RESULTS_PER_QUERY = 100
MAX_LIMIT = 100
I64_MAX = 9223372036854775807
SOCKET_TIMEOUT = 5
MAX_CONCURRENT = 32
POW_DIFFICULTY_BITS = 8
CURATOR_FEE_BPS_MAX = 250

_ZIP3_RE = re.compile(r"\A[0-9]{3}\Z")


def _reject_constant(x):
    raise ValueError(f"non-finite constant {x!r}")


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def verify_pow(payload_obj, nonce, difficulty_bits=POW_DIFFICULTY_BITS):
    """SHA256(canonical(payload)+nonce) has >= difficulty leading zero bits."""
    if not isinstance(nonce, str) or not nonce or len(nonce) > 128:
        return False
    digest = hashlib.sha256(_canonical(payload_obj) + b":" + nonce.encode()).digest()
    # count leading zero bits
    bits = 0
    for byte in digest:
        if byte == 0:
            bits += 8
            continue
        bits += 8 - byte.bit_length()
        break
    return bits >= difficulty_bits


def find_pow(payload_obj, difficulty_bits=POW_DIFFICULTY_BITS, limit=200000):
    for i in range(limit):
        nonce = str(i)
        if verify_pow(payload_obj, nonce, difficulty_bits):
            return nonce
    return None


class IndexerState:
    def __init__(self, supported_shards=None, trusted_sellers=None, curator_fee_bps=0):
        if curator_fee_bps is None:
            curator_fee_bps = 0
        if not _is_int(curator_fee_bps) or not (0 <= curator_fee_bps <= CURATOR_FEE_BPS_MAX):
            raise ValueError("curator_fee_bps <= 250 required")
        self.curator_fee_bps = curator_fee_bps
        self.supported_shards = sorted(supported_shards) if supported_shards is not None else list(range(256))
        for s in self.supported_shards:
            if not _is_int(s) or not (0 <= s <= 255):
                raise ValueError("shard 0..255")
        self.trusted_sellers = set(trusted_sellers or [])
        self.listings = {}       # listing_id -> listing dict
        self.tombstones = {}     # listing_id -> tombstone dict (highest revision)
        self.manifest_revisions = {}  # merchant_pubkey -> revision
        self.lock = threading.RLock()

    # ---------- ingest ----------
    def ingest_manifest(self, manifest):
        validate_manifest(manifest)
        pub, rev = manifest["merchant_pubkey"], manifest["revision"]
        with self.lock:
            prev = self.manifest_revisions.get(pub)
            if prev is not None and rev <= prev:
                raise ValueError("revision not monotonic")
            self.manifest_revisions[pub] = rev
            count = 0
            for it in manifest.get("items", []) or []:
                if isinstance(it, dict) and ("listing_id" in it or "id" in it):
                    self._ingest_listing_locked(dict(it), default_seller=pub)
                    count += 1
            return {"manifest_revision": rev, "listings_ingested": count}

    def _seller_of(self, listing, default_seller=None):
        return listing.get("seller") or listing.get("merchant_pubkey") or default_seller

    def _ingest_listing_locked(self, listing, default_seller=None):
        lid = listing.get("listing_id") or listing.get("id")
        if not isinstance(lid, str) or not lid or len(lid) > 128:
            raise ValueError("listing_id required")
        seller = self._seller_of(listing, default_seller)
        if not isinstance(seller, str) or not seller or len(seller) > 256:
            raise ValueError("seller required")
        listing["listing_id"] = lid
        listing["seller"] = seller
        if "gtin14" in listing and listing["gtin14"] is not None:
            validate_gtin14(listing["gtin14"])
            listing["shard"] = gtin_shard_bucket(listing["gtin14"])
        if "zip3" in listing and listing["zip3"] is not None:
            validate_zip3(listing["zip3"])
        if "geohash" in listing and listing["geohash"] is not None:
            validate_geohash(listing["geohash"])
        if "price_atomic" in listing and listing["price_atomic"] is not None:
            if not _is_int(listing["price_atomic"]) or not (1 <= listing["price_atomic"] <= I64_MAX):
                raise ValueError("price_atomic must be int 1..=i64::MAX")
        for k, v in listing.items():
            if isinstance(v, str) and len(v) > 4096:
                raise ValueError("string too long")
            if isinstance(v, str) and any(ord(c) < 0x20 or ord(c) == 0x7F for c in v):
                raise ValueError("control char")
        # tombstone suppresses (re)listing at <= tombstone revision
        rev = listing.get("revision", 1)
        if not _is_int(rev) or rev < 1:
            raise ValueError("listing revision >=1")
        tomb = self.tombstones.get(lid)
        if tomb is not None and rev <= tomb.get("revision", 0):
            return listing
        # WoT / unverified cap + PoW
        verified = seller in self.trusted_sellers or listing.get("verified") is True and seller in self.trusted_sellers
        # Listing explicitly marked verified only counts if seller trusted (server-bound)
        is_verified = seller in self.trusted_sellers
        existing = self.listings.get(lid)
        if not is_verified and existing is None:
            count = sum(1 for l in self.listings.values() if l.get("seller") == seller)
            if count >= MAX_UNVERIFIED_PER_SELLER:
                raise ValueError("MAX_UNVERIFIED_PER_SELLER exceeded")
            nonce = listing.get("pow_nonce")
            base = {k: v for k, v in listing.items() if k not in ("pow_nonce", "shard")}
            if not nonce or not verify_pow(base, nonce):
                raise ValueError("PoW admission required for unverified seller")
        self.listings[lid] = dict(listing)
        return listing

    def ingest_listing(self, listing):
        if not isinstance(listing, dict):
            raise ValueError("listing must be object")
        with self.lock:
            return self._ingest_listing_locked(dict(listing))

    def ingest_tombstone(self, tomb):
        if not isinstance(tomb, dict):
            raise ValueError("tombstone must be object")
        ttype = tomb.get("type") or tomb.get("kind")
        if ttype not in ("SoldOut", "Delisted"):
            raise ValueError("tombstone type must be SoldOut/Delisted")
        lid = tomb.get("listing_id") or tomb.get("id")
        if not isinstance(lid, str) or not lid:
            raise ValueError("tombstone listing_id required")
        rev = tomb.get("revision")
        if not _is_int(rev) or rev < 1:
            raise ValueError("tombstone revision >=1")
        norm = dict(tomb)
        norm["type"] = ttype
        norm["listing_id"] = lid
        with self.lock:
            prev = self.tombstones.get(lid)
            if prev is None or rev > prev.get("revision", 0):
                self.tombstones[lid] = norm
                self.listings.pop(lid, None)
                return norm
            return prev

    def ingest(self, payload):
        if not isinstance(payload, dict):
            raise ValueError("payload must be object")
        if len(str(payload)) > MAX_BODY_BYTES * 2:
            raise ValueError("payload too large")
        out = {"listings": 0, "tombstones": 0, "manifests": 0}
        with self.lock:
            if "manifest" in payload and payload["manifest"] is not None:
                self.ingest_manifest(payload["manifest"])
                out["manifests"] += 1
            # Direct manifest shape
            if payload.get("version") == 1 and "merchant_pubkey" in payload:
                self.ingest_manifest(payload)
                out["manifests"] += 1
            for l in payload.get("listings", []) or []:
                self.ingest_listing(l)
                out["listings"] += 1
            # Single listing shape
            if "listing" in payload and isinstance(payload["listing"], dict):
                self.ingest_listing(payload["listing"])
                out["listings"] += 1
            if payload.get("type") in ("SoldOut", "Delisted"):
                self.ingest_tombstone(payload)
                out["tombstones"] += 1
            for t in payload.get("tombstones", []) or []:
                self.ingest_tombstone(t)
                out["tombstones"] += 1
        return out

    # ---------- query ----------
    def query(self, q):
        if not isinstance(q, dict):
            raise ValueError("query must be object")
        limit = q.get("limit", 20)
        if not _is_int(limit) or limit < 1:
            raise ValueError("limit must be positive int")
        limit = min(limit, MAX_LIMIT)
        max_price = q.get("max_price_atomic")
        if max_price is not None:
            if not _is_int(max_price) or not (1 <= max_price <= I64_MAX):
                raise ValueError("max_price_atomic must be int 1..=i64::MAX")
        zip3 = q.get("zip3")
        if zip3 is not None:
            validate_zip3(zip3)
        geohash = q.get("geohash")
        if geohash is not None:
            validate_geohash(geohash)
        gtin = q.get("gtin14")
        if gtin is not None:
            validate_gtin14(gtin)
        keyword = q.get("keyword") or q.get("q")
        if keyword is not None and (not isinstance(keyword, str) or len(keyword) > 256):
            raise ValueError("keyword invalid")
        category = q.get("category")
        if category is not None and (not isinstance(category, str) or len(category) > 128):
            raise ValueError("category invalid")
        shard_filter = None
        if gtin is not None:
            shard_filter = gtin_shard_bucket(gtin)
        with self.lock:
            results = []
            for l in list(self.listings.values()):
                if l.get("listing_id") in self.tombstones:
                    # only suppress if tombstone rev >= listing rev
                    if self.tombstones[l["listing_id"]].get("revision", 0) >= l.get("revision", 1):
                        continue
                if keyword:
                    hay = " ".join(str(l.get(f, "")) for f in ("title", "name", "description", "category")).lower()
                    if keyword.lower() not in hay:
                        continue
                if category and l.get("category") != category:
                    continue
                if zip3 and l.get("zip3") != zip3:
                    continue
                if geohash and not str(l.get("geohash", "")).startswith(geohash):
                    continue
                if gtin and l.get("gtin14") != gtin:
                    continue
                if shard_filter is not None and l.get("gtin14") and gtin_shard_bucket(l["gtin14"]) != shard_filter:
                    continue
                if max_price is not None:
                    p = l.get("price_atomic")
                    if not _is_int(p) or p > max_price:
                        continue
                results.append(dict(l))
                if len(results) >= limit:
                    break
            tombs = [dict(t) for t in self.tombstones.values()]
            # If query identifies a listing/gtin, still return all highest tombs (bounded)
            tombs = tombs[:MAX_LIMIT]
            return {"results": results, "listings": results, "tombstones": tombs, "count": len(results)}

    def announce(self):
        with self.lock:
            return {
                "type": "RelayAnnouncement",
                "protocol": "mastercoin-discovery/1",
                "supported_shards": list(self.supported_shards),
                "shards": list(self.supported_shards),
                "max_results_per_query": MAX_RESULTS_PER_QUERY,
                "curator_fee_bps": self.curator_fee_bps,
                "paid_ad_slots": 0,
                "paid_ads": 0,
                "max_unverified_per_seller": MAX_UNVERIFIED_PER_SELLER,
            }


# Alias expected by some clients
DiscoveryState = IndexerState


class DiscoveryIndexerServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address, handler_class=None, state=None, admin_token=None,
                 trusted_sellers=None, supported_shards=None, curator_fee_bps=0):
        self.state = state or IndexerState(supported_shards=supported_shards,
                                           trusted_sellers=trusted_sellers,
                                           curator_fee_bps=curator_fee_bps)
        self.admin_token = admin_token
        self.semaphore = threading.BoundedSemaphore(MAX_CONCURRENT)
        super().__init__(server_address, handler_class or DiscoveryRequestHandler)

    @property
    def is_loopback_bind(self):
        host = self.server_address[0] if self.server_address else ""
        return host in ("127.0.0.1", "::1", "localhost", "")

    def read_only(self):
        # Non-loopback without admin token => fail-closed read-only
        return (not self.is_loopback_bind) and not self.admin_token


class DiscoveryRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def setup(self):
        super().setup()
        try:
            self.connection.settimeout(SOCKET_TIMEOUT)
        except Exception:
            pass

    # ---- helpers ----
    def _send_json(self, code, obj):
        body = json.dumps(obj, allow_nan=False, separators=(",", ":")).encode()
        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass

    def _error(self, code, msg):
        self._send_json(code, {"error": msg})

    def _check_csrf(self):
        origin = self.headers.get("Origin")
        if origin is not None:
            # must be same-origin: netloc == Host, scheme http/https
            from urllib.parse import urlparse
            p = urlparse(origin)
            host_hdr = self.headers.get("Host", "")
            if p.scheme not in ("http", "https") or p.netloc != host_hdr:
                return False
        sfs = self.headers.get("Sec-Fetch-Site")
        if sfs is not None and sfs not in ("same-origin", "none"):
            return False
        return True

    def _check_auth(self):
        srv = self.server  # DiscoveryIndexerServer
        if srv.read_only():
            return False
        token = getattr(srv, "admin_token", None)
        if not token:
            return True  # loopback dev mode without token
        hdr = self.headers.get("Authorization", "")
        cand = ""
        if hdr.startswith("Bearer "):
            cand = hdr[7:]
        else:
            cand = self.headers.get("X-Admin-Token", "")
        return bool(cand) and hmac.compare_digest(cand, token)

    def _read_json_body(self):
        """Returns (obj, error_code, error_msg). Enforces framing."""
        # Reject any Transfer-Encoding
        if self.headers.get("Transfer-Encoding") is not None:
            return None, 400, "Transfer-Encoding rejected"
        cls = self.headers.get_all("Content-Length") if hasattr(self.headers, "get_all") else None
        if cls is None:
            v = self.headers.get("Content-Length")
            cls = [v] if v is not None else []
        if len(cls) == 0:
            return None, 411, "Content-Length required"
        if len(cls) > 1:
            return None, 400, "duplicate Content-Length"
        raw = cls[0].strip()
        if not re.fullmatch(r"[0-9]+", raw):
            return None, 400, "invalid Content-Length"
        length = int(raw)
        if length > MAX_BODY_BYTES:
            return None, 413, "body too large"
        # exact Content-Type
        ct = self.headers.get("Content-Type")
        if ct is None or ct.split(";")[0].strip() != "application/json" or ct.strip() != "application/json":
            return None, 415, "Content-Type must be application/json"
        try:
            data = self.rfile.read(length) if length else b""
        except TimeoutError:
            return None, 408, "request timeout"
        except Exception:
            return None, 408, "request timeout"
        if len(data) != length:
            return None, 400, "incomplete body"
        try:
            text = data.decode("utf-8")
        except Exception:
            return None, 400, "invalid utf-8"
        try:
            obj = json.loads(text, parse_constant=_reject_constant)
        except Exception as e:
            return None, 400, f"invalid json: {e}"
        # reject bool-as-number etc handled downstream; ensure allow_nan semantics on dump later
        return obj, None, None

    def _handle_mutating(self, kind):
        if not self._check_csrf():
            return self._error(403, "CSRF check failed")
        if not self._check_auth():
            return self._error(403, "unauthorized / read-only")
        obj, code, msg = self._read_json_body()
        if code is not None:
            return self._error(code, msg)
        if not isinstance(obj, dict):
            return self._error(400, "json object required")
        if len(obj) > 1000:
            return self._error(400, "too many fields")
        try:
            if kind == "ingest":
                res = self.server.state.ingest(obj)
                return self._send_json(200, {"ok": True, **res})
            else:
                res = self.server.state.query(obj)
                return self._send_json(200, res)
        except Exception as e:
            return self._error(400, str(e))

    # ---- routing ----
    def do_GET(self):
        if not self.server.semaphore.acquire(blocking=False):
            return self._error(503, "busy")
        try:
            if self.path.split("?")[0] == "/api/v1/announce":
                return self._send_json(200, self.server.state.announce())
            return self._error(404, "not found")
        finally:
            self.server.semaphore.release()

    def do_POST(self):
        if not self.server.semaphore.acquire(blocking=False):
            return self._error(503, "busy")
        try:
            path = self.path.split("?")[0]
            if path == "/api/v1/ingest":
                return self._handle_mutating("ingest")
            if path == "/api/v1/query":
                # query is read-only search but POST with body: CSRF+framing still enforced,
                # auth not required (clients must verify locally)
                if not self._check_csrf():
                    return self._error(403, "CSRF check failed")
                obj, code, msg = self._read_json_body()
                if code is not None:
                    return self._error(code, msg)
                if not isinstance(obj, dict):
                    return self._error(400, "json object required")
                try:
                    return self._send_json(200, self.server.state.query(obj))
                except Exception as e:
                    return self._error(400, str(e))
            return self._error(404, "not found")
        finally:
            self.server.semaphore.release()

    def do_PUT(self):
        return self._error(405, "method not allowed")

    do_DELETE = do_PUT
    do_PATCH = do_PUT


def main(argv=None):
    ap = argparse.ArgumentParser(description="Mastercoin Discovery Indexer")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--admin-token", default=None)
    args = ap.parse_args(argv)
    srv = DiscoveryIndexerServer((args.host, args.port), admin_token=args.admin_token)
    print(f"listening on {args.host}:{args.port} read_only={srv.read_only()}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
