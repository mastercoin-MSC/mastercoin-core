#!/usr/bin/env python3
"""Freebay self-hostable directory/mirror node (stdlib only, Python 3.9+).

Serves the static Freebay frontend and a small JSON API. No third-party
packages. State is in-memory by design: this is a mirror/directory node,
not a settlement layer. Restarting clears listings.

Run: python3 freebay_node.py --bind 127.0.0.1 --port 8788 --admin-token <secret>
Tor: bind 127.0.0.1 and point a torrc HiddenServicePort at it (see README).
"""
import argparse
import csv
import hmac
import io
import ipaddress
import json
import math
import os
import re
import socket
import sys
import threading
import time
import unicodedata
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

MAX_BODY_BYTES = 65_536
MAX_ATOMIC = 9_223_372_036_854_775_807
MIN_ATOMIC = 1
MAX_UNVERIFIED_LISTINGS_PER_SELLER = 3
MAX_TOTAL_LISTINGS = 1024
MAX_BIDS_PER_LISTING = 256
MAX_TITLE_LEN = 160
MAX_DESCRIPTION_LEN = 2000
MAX_ID_LEN = 128
MAX_SELLER_LEN = 128
MAX_CATEGORY_LEN = 64
MAX_SEARCH_QUERY_LEN = 256
MAX_SEARCH_WOT_ENTRIES = 1024
MAX_SEARCH_REVOKED_ENTRIES = 1024
REQUEST_TIMEOUT_SECONDS = 5.0
MAX_CONCURRENT_REQUESTS = 32
ANTI_SNIPE_WINDOW_SECONDS = 300
ANTI_SNIPE_EXTENSION_SECONDS = 300
CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; "
    "img-src 'self' data:; object-src 'none'; base-uri 'none'; "
    "frame-ancestors 'none'; form-action 'self'"
)
TERMINAL_STATUSES = ("SoldOut", "Delisted")
STATIC_FILES = {
    "/": "index.html",
    "/index.html": "index.html",
    "/styles.css": "styles.css",
    "/app.js": "app.js",
}
CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
}
_HERE = os.path.realpath(os.path.dirname(os.path.abspath(__file__)))
_ASCII_DIGITS_RE = re.compile(r"^[0-9]+$")


class ApiError(Exception):
    def __init__(self, status, code):
        super().__init__(code)
        self.status = status
        self.code = code


def _reject_json_constant(value):
    raise ValueError("non_finite_json_constant")


def _json_dumps(obj):
    return json.dumps(obj, allow_nan=False)


def _is_loopback_bind(bind):
    if not isinstance(bind, str):
        return False
    host = bind.strip().lower()
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def parse_canonical_int(value):
    """Return int in 1..MAX_ATOMIC or raise ValueError. Rejects bool/float."""
    if isinstance(value, bool):
        raise ValueError("boolean is not a canonical integer")
    if isinstance(value, int):
        result = value
    elif isinstance(value, str):
        stripped = value.strip()
        if not re.fullmatch(r"(0|[1-9][0-9]*)", stripped):
            raise ValueError("not a canonical integer string")
        result = int(stripped)
    else:
        raise ValueError("not a canonical integer")
    if result < MIN_ATOMIC or result > MAX_ATOMIC:
        raise ValueError("integer out of canonical bounds 1..9223372036854775807")
    return result


def parse_finite_number(value, code="invalid_number"):
    """Return finite float; reject bool, non-number, NaN, and +/-Infinity."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ApiError(400, code)
    try:
        f = float(value)
    except (OverflowError, ValueError, TypeError):
        raise ApiError(400, code)
    if not math.isfinite(f):
        raise ApiError(400, code)
    return f


def _validate_text(value, field, max_len, required=True, allow_multiline=False):
    if value is None:
        if required:
            raise ApiError(400, field + "_required")
        return ""
    if not isinstance(value, str):
        raise ApiError(400, "invalid_" + field)
    for ch in value:
        codepoint = ord(ch)
        if allow_multiline:
            if (codepoint < 0x20 and ch not in ("\n", "\t")) or codepoint == 0x7F:
                raise ApiError(400, "invalid_" + field + "_control_chars")
        else:
            if codepoint < 0x20 or codepoint == 0x7F:
                raise ApiError(400, "invalid_" + field + "_control_chars")
    text = value if allow_multiline else value.strip()
    if required and not text.strip():
        raise ApiError(400, field + "_required")
    if len(text) > max_len:
        raise ApiError(400, field + "_too_long")
    return text


def sanitize_csv_cell(value):
    """Collapse control/newline whitespace and neutralize spreadsheet formula injection."""
    text = "" if value is None else str(value)
    collapsed = "".join(
        " " if (c in "\r\n\t\x0b\x0c" or ord(c) < 0x20 or ord(c) == 0x7F) else c
        for c in text
    )
    idx = 0
    while idx < len(collapsed) and (
        collapsed[idx].isspace() or unicodedata.category(collapsed[idx]).startswith("C")
    ):
        idx += 1
    trimmed = collapsed[idx:]
    if trimmed[:1] in ("=", "+", "-", "@", "|", "%"):
        return "'" + collapsed
    return collapsed


class FreebayStore:
    def __init__(
        self,
        clock=None,
        max_total_listings=MAX_TOTAL_LISTINGS,
        max_bids_per_listing=MAX_BIDS_PER_LISTING,
    ):
        self.lock = threading.Lock()
        self._clock = clock if clock is not None else time.time
        self.max_total_listings = max_total_listings
        self.max_bids_per_listing = max_bids_per_listing
        self.listings = {}          # id -> dict
        self.seq = 0
        self.revoked_sellers = set()
        self.verified_sellers = set()
        self.trust = {}             # seller -> finite float score

    @staticmethod
    def _copy_listing(listing):
        out = dict(listing)
        out["bids"] = [dict(b) for b in listing["bids"]]
        return out

    def _active_count_locked(self, seller):
        return sum(
            1
            for x in self.listings.values()
            if x["seller"] == seller and x["status"] == "Active"
        )

    def list_listings(self):
        with self.lock:
            rows = [self._copy_listing(x) for x in self.listings.values()]
        rows.sort(key=lambda r: (r["created_seq"], r["id"]))
        return rows

    def create_listing(self, body):
        # Callers must never self-assert verification or overwrite server trust.
        if "seller_verified" in body and body["seller_verified"] is not None and body["seller_verified"] is not False:
            raise ApiError(403, "seller_verified_cannot_be_self_asserted")
        if "seller_trust" in body and body["seller_trust"] is not None:
            raise ApiError(403, "seller_trust_cannot_be_self_asserted")

        raw_seller = body.get("seller_id") if "seller_id" in body else body.get("seller")
        seller = _validate_text(raw_seller, "seller", MAX_SELLER_LEN, required=True)
        title = _validate_text(body.get("title"), "title", MAX_TITLE_LEN, required=True)
        description = _validate_text(
            body.get("description"),
            "description",
            MAX_DESCRIPTION_LEN,
            required=False,
            allow_multiline=True,
        )
        raw_cat = body.get("category")
        if raw_cat is None or raw_cat == "":
            category = "general"
        else:
            category = _validate_text(raw_cat, "category", MAX_CATEGORY_LEN, required=True)

        explicit_id = None
        if "id" in body and body["id"] is not None:
            explicit_id = _validate_text(body["id"], "id", MAX_ID_LEN, required=True)

        raw_price = body.get("price_atomic") if "price_atomic" in body else body.get("price")
        price = parse_canonical_int(raw_price)

        quantity = 1
        if "quantity" in body and body["quantity"] is not None:
            quantity = parse_canonical_int(body["quantity"])

        ends = None
        if "auction_ends_at" in body and body["auction_ends_at"] is not None:
            ends = parse_canonical_int(body["auction_ends_at"])

        with self.lock:
            if seller in self.revoked_sellers:
                raise ApiError(403, "seller_revoked")
            if len(self.listings) >= self.max_total_listings:
                raise ApiError(429, "listing_capacity_exceeded")
            verified = seller in self.verified_sellers
            if not verified and self._active_count_locked(seller) >= MAX_UNVERIFIED_LISTINGS_PER_SELLER:
                raise ApiError(403, "sybil_cap_exceeded")
            next_seq = self.seq + 1
            lid = explicit_id if explicit_id is not None else ("l%d" % next_seq)
            if lid in self.listings:
                raise ApiError(409, "listing_exists")
            self.seq = next_seq
            trust = self.trust.get(seller, 0.0)
            listing = {
                "id": lid,
                "seller": seller,
                "title": title,
                "description": description,
                "category": category,
                "price_atomic": price,
                "quantity": quantity,
                "status": "Active",
                "created_seq": self.seq,
                "auction_ends_at": ends,
                "highest_bid_atomic": None,
                "highest_bidder": None,
                "bids": [],
                "seller_verified": verified,
                "seller_trust": trust,
            }
            self.listings[lid] = listing
            return self._copy_listing(listing)

    def update_listing(self, body):
        raw_lid = body.get("listing_id") if "listing_id" in body else body.get("id")
        lid = _validate_text(raw_lid, "listing_id", MAX_ID_LEN, required=True)
        status = body.get("status")
        if not isinstance(status, str) or status not in TERMINAL_STATUSES:
            raise ApiError(400, "invalid_tombstone_status")
        with self.lock:
            listing = self.listings.get(lid)
            if listing is None:
                raise ApiError(404, "listing_not_found")
            if listing["status"] in TERMINAL_STATUSES:
                if listing["status"] == status:
                    return self._copy_listing(listing)
                raise ApiError(409, "tombstone_monotonic_violation")
            listing["status"] = status
            return self._copy_listing(listing)

    def bid(self, body):
        raw_lid = body.get("listing_id") if "listing_id" in body else body.get("id")
        lid = _validate_text(raw_lid, "listing_id", MAX_ID_LEN, required=True)
        raw_bidder = body.get("bidder_id") if "bidder_id" in body else body.get("bidder")
        bidder = _validate_text(raw_bidder, "bidder", MAX_SELLER_LEN, required=True)
        raw_amount = body.get("amount_atomic") if "amount_atomic" in body else body.get("amount")
        amount = parse_canonical_int(raw_amount)
        # Authoritative server clock only; never trust client-supplied timestamps.
        now = int(self._clock())
        with self.lock:
            listing = self.listings.get(lid)
            if listing is None:
                raise ApiError(404, "listing_not_found")
            if listing["status"] != "Active":
                raise ApiError(409, "listing_not_active")
            if listing["auction_ends_at"] is None:
                raise ApiError(400, "not_an_auction")
            if bidder == listing["seller"]:
                raise ApiError(403, "seller_self_bid_rejected")
            if now >= listing["auction_ends_at"]:
                raise ApiError(409, "auction_ended")
            if len(listing["bids"]) >= self.max_bids_per_listing:
                raise ApiError(429, "bid_cap_exceeded")
            floor = listing["highest_bid_atomic"] or listing["price_atomic"]
            if listing["highest_bid_atomic"] is not None and amount <= floor:
                raise ApiError(409, "bid_too_low")
            if listing["highest_bid_atomic"] is None and amount < floor:
                raise ApiError(409, "bid_too_low")
            extended = False
            remaining = listing["auction_ends_at"] - now
            if 0 < remaining <= ANTI_SNIPE_WINDOW_SECONDS:
                if listing["auction_ends_at"] > MAX_ATOMIC - ANTI_SNIPE_EXTENSION_SECONDS:
                    raise ApiError(409, "auction_extension_overflow")
                listing["auction_ends_at"] += ANTI_SNIPE_EXTENSION_SECONDS
                extended = True
            listing["highest_bid_atomic"] = amount
            listing["highest_bidder"] = bidder
            listing["bids"].append({"bidder": bidder, "amount_atomic": amount, "at": now})
            out = self._copy_listing(listing)
            out["extended"] = extended
            out["anti_snipe_extension_seconds"] = ANTI_SNIPE_EXTENSION_SECONDS if extended else 0
            return out

    def search(self, body):
        raw_query = body.get("query")
        if raw_query is None:
            query = ""
        elif isinstance(raw_query, str):
            if len(raw_query) > MAX_SEARCH_QUERY_LEN:
                raise ApiError(400, "query_too_long")
            query = raw_query.lower()
        else:
            raise ApiError(400, "invalid_query")

        raw_cat = body.get("category")
        if raw_cat is None or raw_cat == "":
            category = None
        else:
            category = _validate_text(raw_cat, "category", MAX_CATEGORY_LEN, required=True)

        raw_wot = body.get("wot") if "wot" in body else body.get("trust")
        wot = {}
        if raw_wot is not None:
            if not isinstance(raw_wot, dict):
                raise ApiError(400, "invalid_wot")
            if len(raw_wot) > MAX_SEARCH_WOT_ENTRIES:
                raise ApiError(400, "wot_too_large")
            for k, v in raw_wot.items():
                if not isinstance(k, str) or len(k) > MAX_SELLER_LEN:
                    raise ApiError(400, "invalid_wot")
                wot[k] = parse_finite_number(v, "invalid_wot")

        raw_revoked = body.get("revoked") if "revoked" in body else body.get("revoked_sellers")
        req_revoked = set()
        if raw_revoked is not None:
            if not isinstance(raw_revoked, list):
                raise ApiError(400, "invalid_revoked")
            if len(raw_revoked) > MAX_SEARCH_REVOKED_ENTRIES:
                raise ApiError(400, "revoked_too_large")
            for item in raw_revoked:
                if not isinstance(item, str) or len(item) > MAX_SELLER_LEN:
                    raise ApiError(400, "invalid_revoked")
                req_revoked.add(item)

        with self.lock:
            revoked = set(self.revoked_sellers) | req_revoked
            trust_snapshot = dict(self.trust)
            rows = [self._copy_listing(x) for x in self.listings.values() if x["status"] == "Active"]

        results = []
        for row in rows:
            if row["seller"] in revoked:
                continue
            if category and row["category"] != category:
                continue
            hay = (row["title"] + " " + row["description"] + " " + row["category"]).lower()
            if query and query not in hay:
                continue
            if row["seller"] in wot:
                score = wot[row["seller"]]
            else:
                score = trust_snapshot.get(row["seller"], row.get("seller_trust", 0.0))
            row["trust_score"] = float(score)
            results.append(row)
        # WoT-ranked, deterministic: trust desc, price asc, seq asc, id asc. No promoted slots.
        results.sort(key=lambda r: (-r["trust_score"], r["price_atomic"], r["created_seq"], r["id"]))
        return results

    def revoke_seller(self, body):
        raw_seller = body.get("seller_id") if "seller_id" in body else body.get("seller")
        seller = _validate_text(raw_seller, "seller", MAX_SELLER_LEN, required=True)
        with self.lock:
            self.revoked_sellers.add(seller)
            self.verified_sellers.discard(seller)
            for listing in self.listings.values():
                if listing["seller"] == seller:
                    listing["seller_verified"] = False
        return {"seller": seller, "revoked": True}

    def verify_seller(self, body):
        raw_seller = body.get("seller_id") if "seller_id" in body else body.get("seller")
        seller = _validate_text(raw_seller, "seller", MAX_SELLER_LEN, required=True)
        verified = body.get("verified", True)
        if not isinstance(verified, bool):
            raise ApiError(400, "invalid_verified")
        trust = None
        if "trust" in body and body["trust"] is not None:
            trust = parse_finite_number(body["trust"], "invalid_trust")
        with self.lock:
            if verified and seller in self.revoked_sellers:
                raise ApiError(409, "seller_revoked")
            if verified:
                self.verified_sellers.add(seller)
            else:
                self.verified_sellers.discard(seller)
            if trust is not None:
                self.trust[seller] = trust
            effective_trust = self.trust.get(seller, 0.0)
            for listing in self.listings.values():
                if listing["seller"] == seller:
                    listing["seller_verified"] = verified
                    listing["seller_trust"] = effective_trust
        return {"seller": seller, "verified": verified, "trust": effective_trust}


Store = FreebayStore


class FreebayHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = MAX_CONCURRENT_REQUESTS

    def __init__(
        self,
        server_address,
        handler_cls,
        store=None,
        admin_token=None,
        read_only=False,
        max_concurrent=MAX_CONCURRENT_REQUESTS,
        request_timeout=REQUEST_TIMEOUT_SECONDS,
    ):
        self.store = store if store is not None else FreebayStore()
        self.admin_token = admin_token if admin_token else None
        self.read_only = bool(read_only)
        self.request_timeout = float(request_timeout)
        self._conn_sem = threading.BoundedSemaphore(max(1, int(max_concurrent)))
        super().__init__(server_address, handler_cls)

    def process_request(self, request, client_address):
        if not self._conn_sem.acquire(blocking=False):
            try:
                request.settimeout(1.0)
                body = b'{"error":"server_busy"}'
                resp = (
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Content-Type: application/json\r\n"
                    b"Content-Length: "
                    + str(len(body)).encode("ascii")
                    + b"\r\nConnection: close\r\n\r\n"
                    + body
                )
                request.sendall(resp)
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            request.settimeout(self.request_timeout)
            super().process_request(request, client_address)
        except Exception:
            self._conn_sem.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._conn_sem.release()

    def handle_error(self, request, client_address):
        _, exc, _ = sys.exc_info()
        if isinstance(exc, (BrokenPipeError, ConnectionResetError, TimeoutError, socket.timeout)):
            return
        super().handle_error(request, client_address)


class Handler(BaseHTTPRequestHandler):
    server_version = "FreebayNode/1.0"

    def setup(self):
        timeout = getattr(self.server, "request_timeout", REQUEST_TIMEOUT_SECONDS)
        try:
            self.request.settimeout(timeout)
        except OSError:
            pass
        super().setup()

    def log_message(self, fmt, *args):  # keep stdout quiet for tests/hosts
        pass

    def _headers(self, content_type, length):
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")

    def _send(self, status, payload, content_type="application/json"):
        if isinstance(payload, (dict, list)):
            body = _json_dumps(payload).encode("utf-8")
        elif isinstance(payload, str):
            body = payload.encode("utf-8")
        else:
            body = payload
        self.send_response(status)
        self._headers(content_type, len(body))
        self.end_headers()
        if self.command != "HEAD":
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def _check_csrf(self):
        # Require strict application/json Content-Type on all POST/PUT/PATCH/DELETE.
        ct = self.headers.get("Content-Type") or ""
        parts = [p.strip() for p in ct.split(";")]
        if parts[0].lower() != "application/json":
            raise ApiError(415, "unsupported_media_type")
        for param in parts[1:]:
            if not param:
                continue
            k, sep, v = param.partition("=")
            if sep and k.strip().lower() == "charset":
                if v.strip().strip('"').lower() not in ("utf-8", "utf8"):
                    raise ApiError(415, "unsupported_media_type")

        sec_fetch_site = self.headers.get("Sec-Fetch-Site")
        if sec_fetch_site is not None:
            if sec_fetch_site.strip().lower() not in ("same-origin", "none"):
                raise ApiError(403, "csrf_cross_origin_rejected")

        origin = self.headers.get("Origin")
        if origin is not None:
            origin_str = origin.strip()
            if not origin_str or origin_str.lower() == "null":
                raise ApiError(403, "csrf_origin_mismatch")
            parsed_origin = urlparse(origin_str)
            host = (self.headers.get("Host") or "").strip().lower()
            if (
                parsed_origin.scheme not in ("http", "https")
                or not parsed_origin.netloc
                or parsed_origin.path != ""
                or parsed_origin.params
                or parsed_origin.query
                or parsed_origin.fragment
                or not host
                or parsed_origin.netloc.lower() != host
            ):
                raise ApiError(403, "csrf_origin_mismatch")

    def _check_writable(self):
        if getattr(self.server, "read_only", False):
            raise ApiError(403, "read_only_mode")

    def _require_admin(self):
        self._check_writable()
        expected = getattr(self.server, "admin_token", None)
        if not expected:
            raise ApiError(403, "admin_auth_not_configured")
        provided = self.headers.get("X-Freebay-Admin-Token")
        if provided is None:
            auth = self.headers.get("Authorization") or ""
            if auth.startswith("Bearer "):
                provided = auth[7:]
        if not provided or not hmac.compare_digest(
            provided.encode("utf-8"), expected.encode("utf-8")
        ):
            raise ApiError(401, "admin_auth_required")

    def _read_json(self):
        if self.headers.get("Transfer-Encoding") is not None:
            raise ApiError(400, "transfer_encoding_not_supported")
        cl_values = self.headers.get_all("Content-Length") or []
        if len(cl_values) == 0:
            raise ApiError(411, "length_required")
        if len(cl_values) > 1:
            raise ApiError(400, "invalid_content_length")
        raw_cl = cl_values[0].strip()
        if not _ASCII_DIGITS_RE.match(raw_cl):
            raise ApiError(400, "invalid_content_length")
        length = int(raw_cl)
        if length < 0:
            raise ApiError(400, "invalid_content_length")
        if length > MAX_BODY_BYTES:
            raise ApiError(413, "payload_too_large")
        if length == 0:
            return {}
        try:
            raw = self.rfile.read(length)
        except (socket.timeout, TimeoutError):
            raise ApiError(408, "request_timeout")
        if len(raw) > MAX_BODY_BYTES:
            raise ApiError(413, "payload_too_large")
        if len(raw) != length:
            raise ApiError(400, "incomplete_body")
        try:
            data = json.loads(raw.decode("utf-8"), parse_constant=_reject_json_constant)
        except (ValueError, UnicodeDecodeError):
            raise ApiError(400, "invalid_json")
        if not isinstance(data, dict):
            raise ApiError(400, "json_object_required")
        return data

    def _dispatch(self):
        parsed = urlparse(self.path)
        path = parsed.path
        store = self.server.store
        try:
            if self.command in ("POST", "PUT", "PATCH", "DELETE"):
                self._check_csrf()
                body = self._read_json() if self.command in ("POST", "PUT", "PATCH") else {}
            else:
                body = {}
            if path == "/api/v1/health" and self.command == "GET":
                return self._send(
                    200,
                    {
                        "status": "ok",
                        "service": "freebay-node",
                        "max_body_bytes": MAX_BODY_BYTES,
                        "max_unverified_listings_per_seller": MAX_UNVERIFIED_LISTINGS_PER_SELLER,
                        "max_total_listings": store.max_total_listings,
                        "max_bids_per_listing": store.max_bids_per_listing,
                        "read_only": self.server.read_only,
                        "admin_auth_configured": bool(self.server.admin_token),
                    },
                )
            if path == "/api/v1/listings" and self.command == "GET":
                return self._send(200, {"listings": store.list_listings()})
            if path == "/api/v1/listings" and self.command == "POST":
                self._check_writable()
                return self._send(201, {"listing": store.create_listing(body)})
            if path == "/api/v1/listings/update" and self.command == "POST":
                self._require_admin()
                return self._send(200, {"listing": store.update_listing(body)})
            if path == "/api/v1/auctions/bid" and self.command == "POST":
                self._check_writable()
                return self._send(200, {"listing": store.bid(body)})
            if path == "/api/v1/search" and self.command == "POST":
                results = store.search(body)
                return self._send(200, {"results": results, "promoted": []})
            if path == "/api/v1/sellers/revoke" and self.command == "POST":
                self._require_admin()
                return self._send(200, store.revoke_seller(body))
            if path == "/api/v1/sellers/verify" and self.command == "POST":
                self._require_admin()
                return self._send(200, store.verify_seller(body))
            if path == "/api/v1/export/csv" and self.command == "GET":
                return self._send_csv()
            if path in STATIC_FILES and self.command in ("GET", "HEAD"):
                return self._send_static(STATIC_FILES[path])
            return self._send(404, {"error": "not_found"})
        except ApiError as exc:
            return self._send(exc.status, {"error": exc.code})
        except ValueError as exc:
            return self._send(400, {"error": str(exc)})

    def _send_csv(self):
        rows = self.server.store.list_listings()
        buf = io.StringIO()
        writer = csv.writer(buf, lineterminator="\r\n")
        writer.writerow(["id", "seller", "title", "category", "price_atomic", "status"])
        for r in rows:
            writer.writerow([
                sanitize_csv_cell(r["id"]),
                sanitize_csv_cell(r["seller"]),
                sanitize_csv_cell(r["title"]),
                sanitize_csv_cell(r["category"]),
                r["price_atomic"],
                sanitize_csv_cell(r["status"]),
            ])
        body = buf.getvalue().encode("utf-8")
        self.send_response(200)
        self._headers("text/csv; charset=utf-8", len(body))
        self.send_header("Content-Disposition", "attachment; filename=freebay-export.csv")
        self.end_headers()
        if self.command != "HEAD":
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def _send_static(self, name):
        full = os.path.realpath(os.path.join(_HERE, name))
        if os.path.commonpath([full, _HERE]) != _HERE or not os.path.isfile(full):
            return self._send(404, {"error": "not_found"})
        with open(full, "rb") as fh:
            body = fh.read()
        ctype = CONTENT_TYPES.get(os.path.splitext(name)[1], "application/octet-stream")
        return self._send(200, body, ctype)

    do_GET = _dispatch
    do_POST = _dispatch
    do_HEAD = _dispatch
    do_PUT = _dispatch
    do_PATCH = _dispatch
    do_DELETE = _dispatch


def create_server(
    bind,
    port,
    store=None,
    admin_token=None,
    read_only=None,
    max_concurrent=MAX_CONCURRENT_REQUESTS,
    request_timeout=REQUEST_TIMEOUT_SECONDS,
):
    if read_only is None:
        # Fail closed: non-loopback bind without an explicit admin token starts read-only.
        read_only = (not _is_loopback_bind(bind)) and (not admin_token)
    return FreebayHTTPServer(
        (bind, port),
        Handler,
        store=store,
        admin_token=admin_token,
        read_only=read_only,
        max_concurrent=max_concurrent,
        request_timeout=request_timeout,
    )


def main(argv=None):
    parser = argparse.ArgumentParser(description="Freebay directory/mirror node")
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8788)
    parser.add_argument(
        "--admin-token",
        default=os.environ.get("FREEBAY_ADMIN_TOKEN"),
        help="Operator bearer token for admin mutations (X-Freebay-Admin-Token)",
    )
    parser.add_argument(
        "--read-only",
        action="store_true",
        help="Force read-only mirror mode (disables all mutating POST endpoints)",
    )
    args = parser.parse_args(argv)
    read_only = True if args.read_only else None
    server = create_server(
        args.bind,
        args.port,
        admin_token=args.admin_token,
        read_only=read_only,
    )
    mode = "read-only" if server.read_only else ("admin-authenticated" if server.admin_token else "loopback-no-admin")
    print("freebay-node listening on %s:%d (%s)" % (args.bind, args.port, mode))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
