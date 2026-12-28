"""Live ephemeral-port HTTP E2E & security regression tests for freebay_node (stdlib unittest)."""
import csv
import importlib.util
import io
import json
import os
import socket
import threading
import unittest
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC = importlib.util.spec_from_file_location("freebay_node", os.path.join(HERE, "freebay_node.py"))
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)
EXPECTED_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; "
    "img-src 'self' data:; object-src 'none'; base-uri 'none'; "
    "frame-ancestors 'none'; form-action 'self'"
)
ADMIN_TOKEN = "test-operator-secret-token-989"


def raw_http_request(port, request_bytes):
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(request_bytes)
        chunks = []
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
    raw = b"".join(chunks).decode("utf-8", errors="replace")
    head, _, body = raw.partition("\r\n\r\n")
    status_line = head.splitlines()[0] if head else ""
    status = int(status_line.split()[1]) if len(status_line.split()) >= 2 else 0
    return status, head, body


class FreebayE2E(unittest.TestCase):
    def setUp(self):
        self.clock_now = [1000]
        self.store = MOD.FreebayStore(clock=lambda: self.clock_now[0])
        self.server = MOD.create_server(
            "127.0.0.1", 0, store=self.store, admin_token=ADMIN_TOKEN
        )
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        self.thread.start()
        self.base = "http://127.0.0.1:%d" % self.port

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def call(self, method, path, body=None, raw=None, headers=None, admin=False):
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
        hdrs = {"Content-Type": "application/json"}
        if admin:
            hdrs["X-Freebay-Admin-Token"] = ADMIN_TOKEN
        if headers:
            hdrs.update(headers)
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=hdrs)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, resp.headers, resp.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.headers, e.read().decode()

    def verify_seller(self, seller, verified=True, trust=None):
        body = {"seller": seller, "verified": verified}
        if trust is not None:
            body["trust"] = trust
        status, _, text = self.call("POST", "/api/v1/sellers/verify", body, admin=True)
        return status, json.loads(text)

    def create(self, seller="alice", title="Widget", price=100000000, **kw):
        body = {"seller": seller, "title": title, "price_atomic": price}
        body.update(kw)
        status, _, text = self.call("POST", "/api/v1/listings", body)
        return status, json.loads(text)

    def test_health_and_csp_headers(self):
        status, headers, text = self.call("GET", "/api/v1/health")
        self.assertEqual(status, 200)
        payload = json.loads(text)
        self.assertEqual(payload["status"], "ok")
        self.assertFalse(payload["read_only"])
        self.assertTrue(payload["admin_auth_configured"])
        self.assertEqual(headers.get("Content-Security-Policy"), EXPECTED_CSP)
        self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(headers.get("Referrer-Policy"), "no-referrer")

    def test_static_frontend_served_with_csp(self):
        status, headers, text = self.call("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("Freebay", text)
        self.assertEqual(headers.get("Content-Security-Policy"), EXPECTED_CSP)

    def test_wot_ranked_deterministic_no_promoted(self):
        self.assertEqual(self.verify_seller("low", verified=True, trust=1)[0], 200)
        self.assertEqual(self.verify_seller("high", verified=True, trust=90)[0], 200)
        self.assertEqual(self.verify_seller("mid", verified=True, trust=50)[0], 200)
        self.create(seller="low", title="Cheap thing", price=100)
        self.create(seller="high", title="Pricey thing", price=999999)
        self.create(seller="mid", title="Mid thing", price=500)
        status, _, text = self.call("POST", "/api/v1/search", {"query": "thing"})
        data = json.loads(text)
        self.assertEqual(status, 200)
        self.assertEqual([r["seller"] for r in data["results"]], ["high", "mid", "low"])
        self.assertEqual(data["promoted"], [])
        # Deterministic: identical repeat call yields identical order.
        _, _, text2 = self.call("POST", "/api/v1/search", {"query": "thing"})
        self.assertEqual(json.loads(text2)["results"], data["results"])
        # Client-local WoT override also works deterministically.
        status, _, text3 = self.call(
            "POST", "/api/v1/search", {"query": "thing", "wot": {"low": 100, "high": 1, "mid": 50}}
        )
        self.assertEqual(status, 200)
        self.assertEqual([r["seller"] for r in json.loads(text3)["results"]], ["low", "mid", "high"])

    def test_cold_start_sybil_cap_three(self):
        for i in range(MOD.MAX_UNVERIFIED_LISTINGS_PER_SELLER):
            status, _ = self.create(seller="newbie", title="Item %d" % i, price=100 + i)
            self.assertEqual(status, 201)
        status, data = self.create(seller="newbie", title="One too many", price=1)
        self.assertEqual(status, 403)
        self.assertEqual(data["error"], "sybil_cap_exceeded")

    def test_verified_seller_not_capped(self):
        self.assertEqual(self.verify_seller("pro", verified=True)[0], 200)
        for i in range(5):
            status, _ = self.create(seller="pro", title="Pro %d" % i, price=100)
            self.assertEqual(status, 201)

    def test_revoked_seller_blocked_and_hidden(self):
        self.assertEqual(self.verify_seller("badactor", verified=True)[0], 200)
        status, _ = self.create(seller="badactor", title="Shady", price=100)
        self.assertEqual(status, 201)
        status, _, _ = self.call("POST", "/api/v1/sellers/revoke", {"seller": "badactor"}, admin=True)
        self.assertEqual(status, 200)
        status, data = self.create(seller="badactor", title="Again", price=100)
        self.assertEqual(status, 403)
        self.assertEqual(data["error"], "seller_revoked")
        _, _, text = self.call("POST", "/api/v1/search", {"query": ""})
        self.assertNotIn("badactor", [r["seller"] for r in json.loads(text)["results"]])

    def test_auction_self_bid_rejected_and_anti_snipe_uses_server_clock(self):
        self.assertEqual(self.verify_seller("seller1", verified=True)[0], 200)
        status, data = self.create(
            seller="seller1", title="Auction item", price=1000, auction_ends_at=2000
        )
        self.assertEqual(status, 201)
        lid = data["listing"]["id"]
        self.clock_now[0] = 1000
        status, _, text = self.call(
            "POST",
            "/api/v1/auctions/bid",
            {"listing_id": lid, "bidder": "seller1", "amount_atomic": 2000},
        )
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(text)["error"], "seller_self_bid_rejected")

        # Server clock at 1750 is within final 300s (ends 2000) -> +300s extension.
        # Forged client "now": 100 must be ignored!
        self.clock_now[0] = 1750
        status, _, text = self.call(
            "POST",
            "/api/v1/auctions/bid",
            {"listing_id": lid, "bidder": "buyer1", "amount_atomic": 2000, "now": 100},
        )
        out = json.loads(text)
        self.assertEqual(status, 200)
        self.assertTrue(out["listing"]["extended"])
        self.assertEqual(out["listing"]["auction_ends_at"], 2300)

        # Early server clock (1100 vs ends 2300) does not extend even if client sends "now": 2250.
        self.clock_now[0] = 1100
        status, _, text = self.call(
            "POST",
            "/api/v1/auctions/bid",
            {"listing_id": lid, "bidder": "buyer2", "amount_atomic": 3000, "now": 2250},
        )
        self.assertEqual(status, 200)
        self.assertFalse(json.loads(text)["listing"]["extended"])

        # Expired auction at server clock 2400 rejects bid even if client forges "now": 1000.
        self.clock_now[0] = 2400
        status, _, text = self.call(
            "POST",
            "/api/v1/auctions/bid",
            {"listing_id": lid, "bidder": "buyer3", "amount_atomic": 4000, "now": 1000},
        )
        self.assertEqual(status, 409)
        self.assertEqual(json.loads(text)["error"], "auction_ended")

    def test_monotonic_tombstones(self):
        _, data = self.create(seller="alice", title="To sell out", price=100)
        lid = data["listing"]["id"]
        status, _, text = self.call(
            "POST", "/api/v1/listings/update", {"id": lid, "status": "SoldOut"}, admin=True
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(text)["listing"]["status"], "SoldOut")
        status, _, _ = self.call(
            "POST", "/api/v1/listings/update", {"id": lid, "status": "Active"}, admin=True
        )
        self.assertEqual(status, 400)  # tombstones never revert; Active is not a tombstone
        status, _, text = self.call(
            "POST", "/api/v1/listings/update", {"id": lid, "status": "Delisted"}, admin=True
        )
        self.assertEqual(status, 409)
        self.assertEqual(json.loads(text)["error"], "tombstone_monotonic_violation")
        status, _, text = self.call(
            "POST", "/api/v1/listings/update", {"id": lid, "status": "SoldOut"}, admin=True
        )
        self.assertEqual(status, 200)  # same tombstone is idempotent

    def test_oversized_payload_413(self):
        raw = b'{"seller":"a","title":"' + b"x" * 70000 + b'","price_atomic":1}'
        self.assertGreater(len(raw), 65536)
        status, _, _ = self.call("POST", "/api/v1/listings", raw=raw)
        self.assertEqual(status, 413)

    def test_canonical_int_bounds(self):
        self.assertEqual(self.verify_seller("bounder", verified=True)[0], 200)
        for bad in (0, -5, 9223372036854775808, 1.5, True, "1.5", "007"):
            status, _ = self.create(seller="bounder", title="Bad price", price=bad)
            self.assertEqual(status, 400, "price %r should be rejected" % (bad,))
        status, _ = self.create(seller="bounder", title="Max price", price=9223372036854775807)
        self.assertEqual(status, 201)

    def test_csv_formula_injection_leading_newline(self):
        # API input validation rejects control chars (\n) in title outright.
        status, data = self.create(seller="cpa", title="\n=CMD", price=100)
        self.assertEqual(status, 400)
        self.assertEqual(data["error"], "invalid_title_control_chars")
        # Defense-in-depth: sanitize_csv_cell collapses newlines/tabs before prefix check.
        for payload in ("\n=CMD", "\r\n=CMD", "\t+1+1", " \x0b-1", "\x0c@SUM(1,2)", "|calc"):
            cleaned = MOD.sanitize_csv_cell(payload)
            self.assertTrue(cleaned.startswith("'"), (payload, cleaned))
            self.assertNotIn("\n", cleaned)
            self.assertNotIn("\r", cleaned)
        # Live CSV export neutralizes leading formula tokens cleanly.
        self.assertEqual(self.verify_seller("cpa2", verified=True)[0], 200)
        for formula in ("=2+5", "+1+1", "-1+1", "@SUM(1,2)", "|calc", "  =CMD"):
            st, _ = self.create(seller="cpa2", title=formula, price=100)
            self.assertEqual(st, 201)
        status, _, text = self.call("GET", "/api/v1/export/csv")
        self.assertEqual(status, 200)
        rows = list(csv.reader(io.StringIO(text)))
        titles = [r[2] for r in rows[1:]]
        for t in titles:
            self.assertTrue(t.startswith("'"), t)
            self.assertNotIn("\n", t)
            self.assertNotIn("\r", t)
        self.assertIn("'=2+5", titles)

    # --- Security Regression Tests ---

    def test_negative_malformed_content_length_and_transfer_encoding(self):
        # Content-Length: -1 -> 400 (no OOM/hang!)
        st, _, body = raw_http_request(
            self.port,
            b"POST /api/v1/search HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Length: -1\r\n"
            b"Connection: close\r\n\r\n{}",
        )
        self.assertEqual(st, 400)
        self.assertEqual(json.loads(body)["error"], "invalid_content_length")

        # Non-integer Content-Length -> 400
        st, _, _ = raw_http_request(
            self.port,
            b"POST /api/v1/search HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Length: +5\r\n"
            b"Connection: close\r\n\r\n{}",
        )
        self.assertEqual(st, 400)

        # Duplicate Content-Length -> 400
        st, _, _ = raw_http_request(
            self.port,
            b"POST /api/v1/search HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Length: 2\r\n"
            b"Content-Length: 2\r\n"
            b"Connection: close\r\n\r\n{}",
        )
        self.assertEqual(st, 400)

        # Transfer-Encoding: chunked -> 400
        st, _, body = raw_http_request(
            self.port,
            b"POST /api/v1/search HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Content-Type: application/json\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"Connection: close\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
        )
        self.assertEqual(st, 400)
        self.assertEqual(json.loads(body)["error"], "transfer_encoding_not_supported")

        # Missing Content-Length on POST -> 411
        st, _, body = raw_http_request(
            self.port,
            b"POST /api/v1/search HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Content-Type: application/json\r\n"
            b"Connection: close\r\n\r\n",
        )
        self.assertEqual(st, 411)
        self.assertEqual(json.loads(body)["error"], "length_required")

    def test_nan_and_infinity_rejected(self):
        for raw in (
            b'{"wot":{"alice":NaN}}',
            b'{"wot":{"alice":Infinity}}',
            b'{"wot":{"alice":-Infinity}}',
        ):
            status, _, text = self.call("POST", "/api/v1/search", raw=raw)
            self.assertEqual(status, 400, raw)
            self.assertEqual(json.loads(text)["error"], "invalid_json")
        # Direct store-level non-finite & bool checks
        for bad in (float("nan"), float("inf"), float("-inf"), True, False, "5"):
            with self.assertRaises(MOD.ApiError) as ctx:
                self.store.verify_seller({"seller": "alice", "trust": bad})
            self.assertEqual(ctx.exception.status, 400)

    def test_caller_self_asserted_verified_and_trust_rejected(self):
        status, data = self.create(
            seller="sybil", title="Fake verified", price=100, seller_verified=True
        )
        self.assertEqual(status, 403)
        self.assertEqual(data["error"], "seller_verified_cannot_be_self_asserted")
        self.assertNotIn("sybil", self.store.verified_sellers)

        status, data = self.create(
            seller="sybil", title="Fake trust", price=100, seller_trust=99999
        )
        self.assertEqual(status, 403)
        self.assertEqual(data["error"], "seller_trust_cannot_be_self_asserted")
        self.assertNotIn("sybil", self.store.trust)

        # Unauthenticated seller still hits the 3-listing cap.
        for i in range(3):
            self.assertEqual(self.create(seller="sybil", title="Ok %d" % i, price=100)[0], 201)
        self.assertEqual(self.create(seller="sybil", title="Blocked 4th", price=100)[0], 403)

    def test_admin_token_gate_and_non_loopback_read_only(self):
        _, created = self.create(seller="alice", title="Item", price=100)
        lid = created["listing"]["id"]
        # Missing admin token -> 401
        for path, payload in (
            ("/api/v1/sellers/revoke", {"seller": "alice"}),
            ("/api/v1/sellers/verify", {"seller": "alice", "verified": True}),
            ("/api/v1/listings/update", {"id": lid, "status": "Delisted"}),
        ):
            st, _, _ = self.call("POST", path, payload, admin=False)
            self.assertEqual(st, 401, path)
            st, _, _ = self.call(
                "POST", path, payload, headers={"X-Freebay-Admin-Token": "wrong-token"}
            )
            self.assertEqual(st, 401, path)

        # Server with no admin_token configured rejects admin endpoints with 403.
        srv_no_admin = MOD.create_server("127.0.0.1", 0, store=MOD.FreebayStore())
        t = threading.Thread(
            target=srv_no_admin.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        t.start()
        try:
            p = srv_no_admin.server_address[1]
            req = urllib.request.Request(
                "http://127.0.0.1:%d/api/v1/sellers/revoke" % p,
                data=b'{"seller":"alice"}',
                method="POST",
                headers={"Content-Type": "application/json", "X-Freebay-Admin-Token": "any"},
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req, timeout=5)
            self.assertEqual(ctx.exception.code, 403)
        finally:
            srv_no_admin.shutdown()
            srv_no_admin.server_close()

        # Non-loopback bind without --admin-token defaults to read-only mode.
        srv_ro = MOD.create_server("0.0.0.0", 0, store=MOD.FreebayStore())
        self.assertTrue(srv_ro.read_only)
        t2 = threading.Thread(
            target=srv_ro.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        t2.start()
        try:
            p2 = srv_ro.server_address[1]
            # Mutation blocked with 403 read_only_mode
            req = urllib.request.Request(
                "http://127.0.0.1:%d/api/v1/listings" % p2,
                data=b'{"seller":"a","title":"b","price_atomic":1}',
                method="POST",
                headers={"Content-Type": "application/json"},
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req, timeout=5)
            self.assertEqual(ctx.exception.code, 403)
            self.assertEqual(json.loads(ctx.exception.read().decode())["error"], "read_only_mode")
            # Search remains available in read-only mode
            req_search = urllib.request.Request(
                "http://127.0.0.1:%d/api/v1/search" % p2,
                data=b'{"query":""}',
                method="POST",
                headers={"Content-Type": "application/json"},
            )
            with urllib.request.urlopen(req_search, timeout=5) as resp:
                self.assertEqual(resp.status, 200)
        finally:
            srv_ro.shutdown()
            srv_ro.server_close()

    def test_csrf_protection(self):
        # Non-JSON Content-Type rejected with 415
        for ctype in (
            "text/plain",
            "text/plain; charset=utf-8",
            "application/x-www-form-urlencoded",
            "multipart/form-data; boundary=abc",
        ):
            st, _, text = self.call(
                "POST", "/api/v1/search", {"query": ""}, headers={"Content-Type": ctype}
            )
            self.assertEqual(st, 415, ctype)
            self.assertEqual(json.loads(text)["error"], "unsupported_media_type")

        # Cross-origin Origin rejected with 403
        for bad_origin in ("https://evil.example", "http://127.0.0.1:9999", "null"):
            st, _, text = self.call(
                "POST", "/api/v1/search", {"query": ""}, headers={"Origin": bad_origin}
            )
            self.assertEqual(st, 403, bad_origin)
            self.assertEqual(json.loads(text)["error"], "csrf_origin_mismatch")

        # Cross-site Sec-Fetch-Site rejected with 403
        st, _, text = self.call(
            "POST", "/api/v1/search", {"query": ""}, headers={"Sec-Fetch-Site": "cross-site"}
        )
        self.assertEqual(st, 403)
        self.assertEqual(json.loads(text)["error"], "csrf_cross_origin_rejected")

        # Valid same-origin request succeeds
        st, _, _ = self.call(
            "POST",
            "/api/v1/search",
            {"query": ""},
            headers={
                "Origin": "http://127.0.0.1:%d" % self.port,
                "Sec-Fetch-Site": "same-origin",
            },
        )
        self.assertEqual(st, 200)

    def test_search_malformed_types_return_400(self):
        bad_bodies = [
            {"wot": ["not", "a", "dict"]},
            {"wot": "bad"},
            {"wot": {"alice": True}},
            {"wot": {"alice": "notanumber"}},
            {"revoked": "alice"},
            {"revoked": {"alice": True}},
            {"revoked": [123]},
            {"query": 12345},
            {"category": ["bad"]},
        ]
        for body in bad_bodies:
            st, _, _ = self.call("POST", "/api/v1/search", body)
            self.assertEqual(st, 400, "body %r should return 400" % (body,))

    def test_caps_and_string_validation(self):
        # String length caps
        self.assertEqual(self.create(seller="a" * 129, title="ok", price=1)[0], 400)
        self.assertEqual(self.create(seller="a", title="t" * 161, price=1)[0], 400)
        self.assertEqual(self.create(seller="a", title="ok", description="d" * 2001, price=1)[0], 400)
        self.assertEqual(self.create(seller="a", title="ok", id="i" * 129, price=1)[0], 400)
        # Control characters rejected in id / seller / title
        for bad in ("bad\x00val", "bad\rval", "bad\nval"):
            self.assertEqual(self.create(seller=bad, title="ok", price=1)[0], 400)
            self.assertEqual(self.create(seller="ok", title=bad, price=1)[0], 400)
            self.assertEqual(self.create(seller="ok", title="ok", id=bad, price=1)[0], 400)

        # Memory cap: max_total_listings & max_bids_per_listing
        tiny_store = MOD.FreebayStore(
            clock=lambda: 1000, max_total_listings=2, max_bids_per_listing=2
        )
        tiny_store.verify_seller({"seller": "s1", "verified": True})
        l1 = tiny_store.create_listing(
            {"seller": "s1", "title": "A1", "price_atomic": 100, "auction_ends_at": 2000}
        )
        tiny_store.create_listing({"seller": "s1", "title": "A2", "price_atomic": 100})
        with self.assertRaises(MOD.ApiError) as ctx:
            tiny_store.create_listing({"seller": "s1", "title": "A3", "price_atomic": 100})
        self.assertEqual(ctx.exception.status, 429)
        self.assertEqual(ctx.exception.code, "listing_capacity_exceeded")

        tiny_store.bid({"listing_id": l1["id"], "bidder": "b1", "amount_atomic": 100})
        tiny_store.bid({"listing_id": l1["id"], "bidder": "b2", "amount_atomic": 200})
        with self.assertRaises(MOD.ApiError) as ctx:
            tiny_store.bid({"listing_id": l1["id"], "bidder": "b3", "amount_atomic": 300})
        self.assertEqual(ctx.exception.status, 429)
        self.assertEqual(ctx.exception.code, "bid_cap_exceeded")

    def test_server_store_isolation(self):
        other_store = MOD.FreebayStore()
        srv2 = MOD.create_server("127.0.0.1", 0, store=other_store)
        t = threading.Thread(
            target=srv2.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        t.start()
        try:
            self.assertEqual(self.create(seller="isolated", title="Only in srv1", price=1)[0], 201)
            p2 = srv2.server_address[1]
            with urllib.request.urlopen("http://127.0.0.1:%d/api/v1/listings" % p2, timeout=5) as resp:
                data = json.loads(resp.read().decode())
            self.assertEqual(data["listings"], [])
        finally:
            srv2.shutdown()
            srv2.server_close()

    def test_concurrent_thread_safety_and_connection_bound(self):
        # Verify concurrent listing/search/verify requests remain race-free.
        errors = []

        def worker(idx):
            try:
                st, _ = self.create(seller="conc_%d" % idx, title="Item %d" % idx, price=100 + idx)
                if st != 201:
                    errors.append(("create", idx, st))
                st2, _, _ = self.call("POST", "/api/v1/search", {"query": "Item"})
                if st2 != 200:
                    errors.append(("search", idx, st2))
            except Exception as exc:
                errors.append(("exc", idx, repr(exc)))

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
        self.assertEqual(errors, [])

        # Verify max_concurrent=1 rejects a second simultaneous slow connection with 503.
        srv_cap = MOD.create_server(
            "127.0.0.1", 0, store=MOD.FreebayStore(), max_concurrent=1, request_timeout=0.5
        )
        t = threading.Thread(
            target=srv_cap.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        t.start()
        try:
            p = srv_cap.server_address[1]
            # Hold slot 1 open with a partial HTTP request (no final CRLF yet).
            slow = socket.create_connection(("127.0.0.1", p), timeout=2)
            slow.sendall(b"GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\n")
            try:
                # Give server a tiny moment to accept slot 1
                import time as _time
                _time.sleep(0.05)
                st, _, body = raw_http_request(
                    p, b"GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
                )
                self.assertEqual(st, 503)
                self.assertEqual(json.loads(body)["error"], "server_busy")
            finally:
                slow.close()
        finally:
            srv_cap.shutdown()
            srv_cap.server_close()


if __name__ == "__main__":
    unittest.main()
