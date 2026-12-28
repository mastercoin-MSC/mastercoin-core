#!/usr/bin/env python3
"""Freebay self-hostable directory/mirror node (stdlib only, Python 3.9+).

Serves the static Freebay frontend and a small JSON API. No third-party
packages. State is in-memory by design: this is a mirror/directory node,
not a settlement layer. Restarting clears listings.

Run: python3 freebay_node.py --bind 127.0.0.1 --port 8788
Tor: bind 127.0.0.1 and point a torrc HiddenServicePort at it (see README).
"""
import argparse
import csv
import io
import json
import os
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

MAX_BODY_BYTES = 65_536
MAX_ATOMIC = 9_223_372_036_854_775_807
MIN_ATOMIC = 1
MAX_UNVERIFIED_LISTINGS_PER_SELLER = 3
ANTI_SNIPE_WINDOW_SECONDS = 300
ANTI_SNIPE_EXTENSION_SECONDS = 300
CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; "
       "img-src 'self' data:; object-src 'none'; base-uri 'none'")
TERMINAL_STATUSES = ("SoldOut", "Delisted")
STATIC_FILES = {"/": "index.html", "/index.html": "index.html",
                "/styles.css": "styles.css", "/app.js": "app.js"}
CONTENT_TYPES = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8",
                 ".js": "text/javascript; charset=utf-8"}
_HERE = os.path.dirname(os.path.abspath(__file__))


def parse_canonical_int(value):
    """Return int in 1..MAX_ATOMIC or raise ValueError. Rejects bool/float."""
    if isinstance(value, bool):
        raise ValueError("boolean is not a canonical integer")
    if isinstance(value, int):
        result = value
    elif isinstance(value, str):
        if not re.fullmatch(r"(0|[1-9][0-9]*)", value.strip()):
            raise ValueError("not a canonical integer string")
        result = int(value.strip())
    else:
        raise ValueError("not a canonical integer")
    if result < MIN_ATOMIC or result > MAX_ATOMIC:
        raise ValueError("integer out of canonical bounds 1..9223372036854775807")
    return result


def sanitize_csv_cell(value):
    """Neutralize spreadsheet formula injection (incl. leading-newline =CMD)."""
    text = "" if value is None else str(value)
    stripped = text.lstrip(" \t\r\n\x0b\x0c")
    if stripped[:1] in ("=", "+", "-", "@", "|", "%"):
        return "'" + stripped
    # Also strip leading newlines generally so a cell can never start a formula line.
    return stripped if text[:1] in (" ", "\t", "\r", "\n") and stripped != text else text


class Store:
    def __init__(self):
        self.lock = threading.Lock()
        self.listings = {}          # id -> dict
        self.seq = 0
        self.revoked_sellers = set()
        self.verified_sellers = set()
        self.trust = {}             # seller -> float score

    def _active_count(self, seller):
        return sum(1 for x in self.listings.values()
                   if x["seller"] == seller and x["status"] == "Active")

    def create_listing(self, body):
        seller = body.get("seller_id") or body.get("seller")
        title = body.get("title")
        if not isinstance(seller, str) or not seller.strip():
            raise ApiError(400, "seller_required")
        if not isinstance(title, str) or not title.strip():
            raise ApiError(400, "title_required")
        seller = seller.strip()
        if seller in self.revoked_sellers:
            raise ApiError(403, "seller_revoked")
        price = parse_canonical_int(body.get("price_atomic", body.get("price")))
        quantity = 1
        if body.get("quantity") is not None:
            quantity = parse_canonical_int(body.get("quantity"))
        verified = bool(body.get("seller_verified") or seller in self.verified_sellers)
        if verified:
            self.verified_sellers.add(seller)
        with self.lock:
            if not verified and self._active_count(seller) >= MAX_UNVERIFIED_LISTINGS_PER_SELLER:
                raise ApiError(403, "sybil_cap_exceeded")
            self.seq += 1
            lid = str(body.get("id") or ("l%d" % self.seq))
            if lid in self.listings:
                raise ApiError(409, "listing_exists")
            trust = body.get("seller_trust", self.trust.get(seller, 0))
            try:
                trust = float(trust)
            except (TypeError, ValueError):
                raise ApiError(400, "invalid_trust")
            self.trust[seller] = trust
            ends = body.get("auction_ends_at")
            if ends is not None:
                ends = parse_canonical_int(ends)
            listing = {
                "id": lid, "seller": seller, "title": title.strip(),
                "description": str(body.get("description") or ""),
                "category": str(body.get("category") or "general"),
                "price_atomic": price, "quantity": quantity,
                "status": "Active", "created_seq": self.seq,
                "auction_ends_at": ends, "highest_bid_atomic": None,
                "highest_bidder": None, "bids": [],
                "seller_verified": verified, "seller_trust": trust,
            }
            self.listings[lid] = listing
            return dict(listing)

    def update_listing(self, body):
        lid = body.get("listing_id") or body.get("id")
        status = body.get("status")
        if status not in TERMINAL_STATUSES:
            raise ApiError(400, "invalid_tombstone_status")
        with self.lock:
            listing = self.listings.get(str(lid))
            if listing is None:
                raise ApiError(404, "listing_not_found")
            if listing["status"] in TERMINAL_STATUSES:
                if listing["status"] == status:
                    return dict(listing)
                raise ApiError(409, "tombstone_monotonic_violation")
            listing["status"] = status
            return dict(listing)

    def bid(self, body):
        lid = body.get("listing_id") or body.get("id")
        bidder = body.get("bidder_id") or body.get("bidder")
        if not isinstance(bidder, str) or not bidder.strip():
            raise ApiError(400, "bidder_required")
        bidder = bidder.strip()
        amount = parse_canonical_int(body.get("amount_atomic", body.get("amount")))
        now = body.get("now")
        now = int(now) if now is not None else int(time.time())
        with self.lock:
            listing = self.listings.get(str(lid))
            if listing is None:
                raise ApiError(404, "listing_not_found")
            if listing["status"] != "Active":
                raise ApiError(409, "listing_not_active")
            if listing["auction_ends_at"] is None:
                raise ApiError(400, "not_an_auction")
            if bidder == listing["seller"]:
                raise ApiError(403, "seller_self_bid_rejected")
            floor = listing["highest_bid_atomic"] or listing["price_atomic"]
            if listing["highest_bid_atomic"] is not None and amount <= floor:
                raise ApiError(409, "bid_too_low")
            if listing["highest_bid_atomic"] is None and amount < floor:
                raise ApiError(409, "bid_too_low")
            if now >= listing["auction_ends_at"]:
                raise ApiError(409, "auction_ended")
            extended = False
            remaining = listing["auction_ends_at"] - now
            if 0 < remaining <= ANTI_SNIPE_WINDOW_SECONDS:
                listing["auction_ends_at"] += ANTI_SNIPE_EXTENSION_SECONDS
                extended = True
            listing["highest_bid_atomic"] = amount
            listing["highest_bidder"] = bidder
            listing["bids"].append({"bidder": bidder, "amount_atomic": amount, "at": now})
            out = dict(listing)
            out["extended"] = extended
            out["anti_snipe_extension_seconds"] = ANTI_SNIPE_EXTENSION_SECONDS if extended else 0
            return out

    def search(self, body):
        query = str(body.get("query") or "").lower()
        category = body.get("category")
        wot = body.get("wot") or body.get("trust") or {}
        revoked = set(self.revoked_sellers) | set(body.get("revoked") or body.get("revoked_sellers") or [])
        with self.lock:
            rows = [dict(x) for x in self.listings.values() if x["status"] == "Active"]
        results = []
        for row in rows:
            if row["seller"] in revoked:
                continue
            if category and row["category"] != category:
                continue
            hay = (row["title"] + " " + row["description"] + " " + row["category"]).lower()
            if query and query not in hay:
                continue
            score = wot.get(row["seller"], row.get("seller_trust", self.trust.get(row["seller"], 0)))
            try:
                score = float(score)
            except (TypeError, ValueError):
                score = 0.0
            row["trust_score"] = score
            results.append(row)
        # WoT-ranked, deterministic: trust desc, price asc, seq asc, id asc. No promoted slots.
        results.sort(key=lambda r: (-r["trust_score"], r["price_atomic"], r["created_seq"], r["id"]))
        return results

    def revoke_seller(self, body):
        seller = body.get("seller_id") or body.get("seller")
        if not isinstance(seller, str) or not seller.strip():
            raise ApiError(400, "seller_required")
        with self.lock:
            self.revoked_sellers.add(seller.strip())
        return {"seller": seller.strip(), "revoked": True}


class ApiError(Exception):
    def __init__(self, status, code):
        super().__init__(code)
        self.status = status
        self.code = code


STORE = Store()


class Handler(BaseHTTPRequestHandler):
    server_version = "FreebayNode/1.0"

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
            body = json.dumps(payload).encode("utf-8")
        elif isinstance(payload, str):
            body = payload.encode("utf-8")
        else:
            body = payload
        self.send_response(status)
        self._headers(content_type, len(body))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _read_json(self):
        length = self.headers.get("Content-Length")
        if length is None:
            return {}
        try:
            length = int(length)
        except ValueError:
            raise ApiError(400, "invalid_content_length")
        if length > MAX_BODY_BYTES:
            raise ApiError(413, "payload_too_large")
        raw = self.rfile.read(length) if length else b""
        if len(raw) > MAX_BODY_BYTES:
            raise ApiError(413, "payload_too_large")
        if not raw:
            return {}
        try:
            data = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise ApiError(400, "invalid_json")
        if not isinstance(data, dict):
            raise ApiError(400, "json_object_required")
        return data

    def _dispatch(self):
        parsed = urlparse(self.path)
        path = parsed.path
        try:
            if self.command in ("POST", "PUT", "PATCH"):
                body = self._read_json()
            else:
                body = {}
            if path == "/api/v1/health" and self.command == "GET":
                return self._send(200, {"status": "ok", "service": "freebay-node",
                                        "max_body_bytes": MAX_BODY_BYTES,
                                        "max_unverified_listings_per_seller": MAX_UNVERIFIED_LISTINGS_PER_SELLER})
            if path == "/api/v1/listings" and self.command == "GET":
                with STORE.lock:
                    rows = [dict(x) for x in STORE.listings.values()]
                rows.sort(key=lambda r: (r["created_seq"], r["id"]))
                return self._send(200, {"listings": rows})
            if path == "/api/v1/listings" and self.command == "POST":
                return self._send(201, {"listing": STORE.create_listing(body)})
            if path == "/api/v1/listings/update" and self.command == "POST":
                return self._send(200, {"listing": STORE.update_listing(body)})
            if path == "/api/v1/auctions/bid" and self.command == "POST":
                return self._send(200, {"listing": STORE.bid(body)})
            if path == "/api/v1/search" and self.command == "POST":
                results = STORE.search(body)
                return self._send(200, {"results": results, "promoted": []})
            if path == "/api/v1/sellers/revoke" and self.command == "POST":
                return self._send(200, STORE.revoke_seller(body))
            if path == "/api/v1/export/csv" and self.command == "GET":
                return self._send_csv()
            if path in STATIC_FILES and self.command in ("GET", "HEAD"):
                return self._send_static(STATIC_FILES[path])
            return self._send(404, {"error": "not_found"})
        except ApiError as exc:
            # ValueError from canonical-int parsing inside store maps to 400.
            return self._send(exc.status, {"error": exc.code})
        except ValueError as exc:
            return self._send(400, {"error": str(exc)})

    def _send_csv(self):
        with STORE.lock:
            rows = sorted((dict(x) for x in STORE.listings.values()),
                          key=lambda r: (r["created_seq"], r["id"]))
        buf = io.StringIO()
        writer = csv.writer(buf, lineterminator="\r\n")
        writer.writerow(["id", "seller", "title", "category", "price_atomic", "status"])
        for r in rows:
            writer.writerow([sanitize_csv_cell(r["id"]), sanitize_csv_cell(r["seller"]),
                             sanitize_csv_cell(r["title"]), sanitize_csv_cell(r["category"]),
                             r["price_atomic"], sanitize_csv_cell(r["status"])])
        body = buf.getvalue().encode("utf-8")
        self.send_response(200)
        self._headers("text/csv; charset=utf-8", len(body))
        self.send_header("Content-Disposition", "attachment; filename=freebay-export.csv")
        self.end_headers()
        self.wfile.write(body)

    def _send_static(self, name):
        full = os.path.normpath(os.path.join(_HERE, name))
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
    do_DELETE = _dispatch


def create_server(bind, port, store=None):
    global STORE
    if store is not None:
        STORE = store
    return ThreadingHTTPServer((bind, port), Handler)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Freebay directory/mirror node")
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8788)
    args = parser.parse_args(argv)
    server = create_server(args.bind, args.port)
    print("freebay-node listening on %s:%d" % (args.bind, args.port))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

