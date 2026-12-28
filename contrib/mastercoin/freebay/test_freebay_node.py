"""Live ephemeral-port HTTP E2E tests for freebay_node (stdlib unittest)."""
import csv
import importlib.util
import io
import json
import os
import threading
import unittest
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC = importlib.util.spec_from_file_location("freebay_node", os.path.join(HERE, "freebay_node.py"))
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)
EXPECTED_CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; "
                "img-src 'self' data:; object-src 'none'; base-uri 'none'")


class FreebayE2E(unittest.TestCase):
    def setUp(self):
        self.server = MOD.create_server("127.0.0.1", 0, store=MOD.Store())
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = "http://127.0.0.1:%d" % self.port

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def call(self, method, path, body=None, raw=None):
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
        req = urllib.request.Request(self.base + path, data=data, method=method,
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, resp.headers, resp.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.headers, e.read().decode()

    def create(self, seller="alice", title="Widget", price=100000000, **kw):
        body = {"seller": seller, "title": title, "price_atomic": price}
        body.update(kw)
        status, _, text = self.call("POST", "/api/v1/listings", body)
        return status, json.loads(text)

    def test_health_and_csp_headers(self):
        status, headers, text = self.call("GET", "/api/v1/health")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(text)["status"], "ok")
        self.assertEqual(headers.get("Content-Security-Policy"), EXPECTED_CSP)
        self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")

    def test_static_frontend_served_with_csp(self):
        status, headers, text = self.call("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("Freebay", text)
        self.assertEqual(headers.get("Content-Security-Policy"), EXPECTED_CSP)

    def test_wot_ranked_deterministic_no_promoted(self):
        self.create(seller="low", title="Cheap thing", price=100, seller_trust=1, seller_verified=True)
        self.create(seller="high", title="Pricey thing", price=999999, seller_trust=90, seller_verified=True)
        self.create(seller="mid", title="Mid thing", price=500, seller_trust=50, seller_verified=True)
        status, _, text = self.call("POST", "/api/v1/search", {"query": "thing"})
        data = json.loads(text)
        self.assertEqual(status, 200)
        self.assertEqual([r["seller"] for r in data["results"]], ["high", "mid", "low"])
        self.assertEqual(data["promoted"], [])
        # Deterministic: identical repeat call yields identical order.
        _, _, text2 = self.call("POST", "/api/v1/search", {"query": "thing"})
        self.assertEqual(json.loads(text2)["results"], data["results"])

    def test_cold_start_sybil_cap_three(self):
        for i in range(MOD.MAX_UNVERIFIED_LISTINGS_PER_SELLER):
            status, _ = self.create(seller="newbie", title="Item %d" % i, price=100 + i)
            self.assertEqual(status, 201)
        status, data = self.create(seller="newbie", title="One too many", price=1)
        self.assertEqual(status, 403)
        self.assertEqual(data["error"], "sybil_cap_exceeded")

    def test_verified_seller_not_capped(self):
        for i in range(5):
            status, _ = self.create(seller="pro", title="Pro %d" % i, price=100, seller_verified=True)
            self.assertEqual(status, 201)

    def test_revoked_seller_blocked_and_hidden(self):
        status, _ = self.create(seller="badactor", title="Shady", price=100, seller_verified=True)
        self.assertEqual(status, 201)
        status, _, _ = self.call("POST", "/api/v1/sellers/revoke", {"seller": "badactor"})
        self.assertEqual(status, 200)
        status, data = self.create(seller="badactor", title="Again", price=100)
        self.assertEqual(status, 403)
        self.assertEqual(data["error"], "seller_revoked")
        _, _, text = self.call("POST", "/api/v1/search", {"query": ""})
        self.assertNotIn("badactor", [r["seller"] for r in json.loads(text)["results"]])

    def test_auction_self_bid_rejected_and_anti_snipe(self):
        status, data = self.create(seller="seller1", title="Auction item", price=1000,
                                   seller_verified=True, auction_ends_at=2000)
        lid = data["listing"]["id"]
        status, data = self.call("POST", "/api/v1/auctions/bid",
                                 {"listing_id": lid, "bidder": "seller1", "amount_atomic": 2000, "now": 1000})
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(data)["error"], "seller_self_bid_rejected")
        # Bid at now=1750 is within final 300s (ends 2000) -> +300s extension.
        status, text = self.call("POST", "/api/v1/auctions/bid",
                                 {"listing_id": lid, "bidder": "buyer1", "amount_atomic": 2000, "now": 1750})
        out = json.loads(text)
        self.assertEqual(status, 200)
        self.assertTrue(out["listing"]["extended"])
        self.assertEqual(out["listing"]["auction_ends_at"], 2300)
        # Early bid does not extend.
        status, text = self.call("POST", "/api/v1/auctions/bid",
                                 {"listing_id": lid, "bidder": "buyer2", "amount_atomic": 3000, "now": 1100})
        self.assertFalse(json.loads(text)["listing"]["extended"])

    def test_monotonic_tombstones(self):
        _, data = self.create(seller="alice", title="To sell out", price=100)
        lid = data["listing"]["id"]
        status, text = self.call("POST", "/api/v1/listings/update", {"id": lid, "status": "SoldOut"})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(text)["listing"]["status"], "SoldOut")
        status, _ = self.call("POST", "/api/v1/listings/update", {"id": lid, "status": "Active"})
        self.assertEqual(status, 400)  # tombstones never revert; Active is not a tombstone
        status, text = self.call("POST", "/api/v1/listings/update", {"id": lid, "status": "Delisted"})
        self.assertEqual(status, 409)
        self.assertEqual(json.loads(text)["error"], "tombstone_monotonic_violation")
        status, text = self.call("POST", "/api/v1/listings/update", {"id": lid, "status": "SoldOut"})
        self.assertEqual(status, 200)  # same tombstone is idempotent

    def test_oversized_payload_413(self):
        raw = b'{"seller":"a","title":"' + b"x" * 70000 + b'","price_atomic":1}'
        self.assertGreater(len(raw), 65536)
        status, _, _ = self.call("POST", "/api/v1/listings", raw=raw)
        self.assertEqual(status, 413)

    def test_canonical_int_bounds(self):
        for bad in (0, -5, 9223372036854775808, 1.5, True, "1.5", "007"):
            status, _ = self.create(seller="bounder", title="Bad price", price=bad, seller_verified=True)
            self.assertEqual(status, 400, "price %r should be rejected" % (bad,))
        status, _ = self.create(seller="bounder", title="Max price", price=9223372036854775807,
                                seller_verified=True)
        self.assertEqual(status, 201)

    def test_csv_formula_injection_leading_newline(self):
        self.create(seller="cpa", title="\n=CMD", price=100, seller_verified=True)
        self.create(seller="cpa2", title="=2+5", price=100, seller_verified=True)
        status, headers, text = self.call("GET", "/api/v1/export/csv")
        self.assertEqual(status, 200)
        rows = list(csv.reader(io.StringIO(text)))
        titles = [r[2] for r in rows[1:]]
        for t in titles:
            self.assertFalse(t.startswith("="), t)
            self.assertFalse(t.startswith("\n="), t)
            self.assertFalse(t.startswith("\n"), t)
        self.assertIn("'=CMD", titles)
        self.assertIn("'=2+5", titles)


if __name__ == "__main__":
    unittest.main()
