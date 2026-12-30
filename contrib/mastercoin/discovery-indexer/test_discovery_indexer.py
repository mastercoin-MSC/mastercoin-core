#!/usr/bin/env python3
"""Tests for discovery indexer. Run:
python -W error::ResourceWarning -m unittest -v contrib/mastercoin/discovery-indexer/test_discovery_indexer.py
"""
from __future__ import annotations

import hashlib
import http.client
import json
import socket
import sys
import threading
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import catalog_crawler as cc  # noqa: E402
import indexer_node as idx  # noqa: E402

PUB = "ab" * 32
PUB2 = "cd" * 32


def make_manifest(items=None, revision=1, pub=PUB):
    items = items if items is not None else [{"gtin14": "00012345600012", "title": "Widget"}]
    return {
        "version": 1, "merchant_pubkey": pub, "revision": revision,
        "item_count": len(items), "published_at_unix": 1000, "expires_at_unix": 2000,
        "merkle_root": cc.compute_merkle_root(items), "items": items,
    }


def signed_listing(lid="l1", seller="seller-unverified", **kw):
    base = {"listing_id": lid, "seller": seller, "title": "Red Widget",
            "category": "widgets", "price_atomic": 500, "gtin14": "00012345600012",
            "zip3": "902", "geohash": "9q8yy", "revision": 1}
    base.update(kw)
    base["signature"] = "sig-" + lid  # raw signed object passed through opaquely
    base["pow_nonce"] = idx.find_pow(base)
    return base


class TestSsrf(unittest.TestCase):
    def test_reject_private_ip_https(self):
        for u in ("https://192.168.1.1/x", "https://10.0.0.5/x", "https://172.16.0.1/x"):
            with self.assertRaises(cc.SsrfError):
                cc.validate_url(u)

    def test_reject_loopback_and_linklocal(self):
        for u in ("https://127.0.0.1/x", "https://169.254.1.1/x", "http://127.0.0.1/x"):
            with self.assertRaises(cc.SsrfError):
                cc.validate_url(u)

    def test_reject_cgnat_and_ipv6_ula(self):
        for u in ("https://100.64.0.1/x", "https://[fd00::1]/x", "https://[::1]/x", "https://[fe80::1]/x"):
            with self.assertRaises(cc.SsrfError):
                cc.validate_url(u)

    def test_reject_http_clearnet_and_raw_ip(self):
        with self.assertRaises(cc.SsrfError):
            cc.validate_url("http://example.com/x")
        with self.assertRaises(cc.SsrfError):
            cc.validate_url("https://8.8.8.8/x")

    def test_allow_https_and_loopback_flag(self):
        self.assertEqual(cc.validate_url("https://example.com/.well-known/mastercoin-catalog.json"),
                         "https://example.com/.well-known/mastercoin-catalog.json")
        self.assertTrue(cc.validate_url("https://127.0.0.1/x", allow_loopback_for_tests=True))

    def test_onion_v3(self):
        onion = "a" * 56 + ".onion"
        self.assertTrue(cc.validate_url(f"http://{onion}:8080/catalog"))
        with self.assertRaises(cc.SsrfError):
            cc.validate_url("http://" + "a" * 55 + ".onion/x")
        with self.assertRaises(cc.SsrfError):
            cc.validate_url("http://" + "A" * 56 + ".onion/x")


class TestManifest(unittest.TestCase):
    def test_valid_manifest_and_merkle(self):
        m = make_manifest()
        self.assertEqual(cc.validate_manifest(m)["item_count"], 1)
        self.assertTrue(cc.verify_merkle_root(m["items"], m["merkle_root"]))

    def test_merkle_mismatch(self):
        m = make_manifest()
        m["merkle_root"] = "0" * 64
        with self.assertRaises(cc.ManifestError):
            cc.validate_manifest(m)

    def test_version_and_bounds(self):
        m = make_manifest(); m["version"] = 2
        with self.assertRaises(cc.ManifestError):
            cc.validate_manifest(m)
        m = make_manifest(); m["item_count"] = 0
        with self.assertRaises(cc.ManifestError):
            cc.validate_manifest(m)
        m = make_manifest(); m["expires_at_unix"] = 1000
        with self.assertRaises(cc.ManifestError):
            cc.validate_manifest(m)

    def test_monotonic_revision(self):
        tr = cc.RevisionTracker()
        cc.validate_manifest(make_manifest(revision=2), tracker=tr)
        with self.assertRaises(cc.ManifestError):
            cc.validate_manifest(make_manifest(revision=2), tracker=tr)
        with self.assertRaises(cc.ManifestError):
            cc.validate_manifest(make_manifest(revision=1), tracker=tr)

    def test_oversize_and_nan_and_bool(self):
        with self.assertRaises(cc.ManifestError):
            cc.parse_manifest_bytes(b"x" * (cc.MAX_MANIFEST_BYTES + 1))
        with self.assertRaises(cc.ManifestError):
            cc.parse_manifest_bytes(b'{"a": NaN}')
        m = make_manifest(); m["revision"] = True
        with self.assertRaises(cc.ManifestError):
            cc.validate_manifest(m)
        raw = json.dumps(make_manifest()).encode().replace(b'"Widget"', b'"Wi\\u0001dget"')
        with self.assertRaises(cc.ManifestError):
            cc.parse_manifest_bytes(raw)

    def test_gtin_shard_consistent(self):
        g = "00012345600012"
        expect = hashlib.sha256(b"Mastercoin/GtinShard/v1\0" + g.encode()).digest()[0]
        self.assertEqual(cc.gtin_shard_bucket(g), expect)
        self.assertTrue(0 <= cc.gtin_shard_bucket(g) <= 255)
        self.assertEqual(cc.gtin_shard_bucket(g), cc.gtin_shard_bucket(g))
        with self.assertRaises(cc.ManifestError):
            cc.gtin_shard_bucket("123")

    def test_zip3_geohash_strict(self):
        self.assertEqual(cc.validate_zip3("902"), "902")
        for bad in ("90a", "902\n", "90", "９０２", 902):
            with self.assertRaises(cc.ManifestError):
                cc.validate_zip3(bad)
        self.assertEqual(cc.validate_geohash("9q8yy"), "9q8yy")
        for bad in ("9Q8", "ab", "abcdefg", "ABC", "9q8yy!"):
            with self.assertRaises(cc.ManifestError):
                cc.validate_geohash(bad)


class TestState(unittest.TestCase):
    def test_tombstone_convergence(self):
        st = idx.IndexerState(trusted_sellers={"s1"})
        st.ingest_listing({"listing_id": "l1", "seller": "s1", "title": "X", "revision": 1})
        st.ingest_tombstone({"type": "SoldOut", "listing_id": "l1", "revision": 5})
        # lower revision tombstone does not regress
        st.ingest_tombstone({"type": "Delisted", "listing_id": "l1", "revision": 3})
        self.assertEqual(st.tombstones["l1"]["revision"], 5)
        self.assertEqual(st.tombstones["l1"]["type"], "SoldOut")
        self.assertNotIn("l1", st.listings)
        res = st.query({})
        self.assertEqual(res["results"], [])
        self.assertEqual(res["tombstones"][0]["revision"], 5)

    def test_unverified_quota_and_pow(self):
        st = idx.IndexerState()
        for i in range(idx.MAX_UNVERIFIED_PER_SELLER):
            st.ingest_listing(signed_listing(lid=f"u{i}"))
        with self.assertRaises(ValueError):
            st.ingest_listing(signed_listing(lid="u-overflow"))
        # without PoW rejected
        st2 = idx.IndexerState()
        bad = {"listing_id": "x1", "seller": "newbie", "title": "Y"}
        with self.assertRaises(ValueError):
            st2.ingest_listing(bad)

    def test_query_filters_and_price_bound(self):
        st = idx.IndexerState(trusted_sellers={"s1"})
        st.ingest_listing({"listing_id": "a", "seller": "s1", "title": "Red Widget", "category": "widgets",
                           "price_atomic": 500, "gtin14": "00012345600012", "zip3": "902", "geohash": "9q8yy", "revision": 1})
        self.assertEqual(len(st.query({"keyword": "red"})["results"]), 1)
        self.assertEqual(len(st.query({"zip3": "902"})["results"]), 1)
        self.assertEqual(len(st.query({"geohash": "9q8"})["results"]), 1)
        self.assertEqual(len(st.query({"gtin14": "00012345600012"})["results"]), 1)
        self.assertEqual(len(st.query({"max_price_atomic": 499})["results"]), 0)
        for bad in (0, -1, True, 2 ** 63):
            with self.assertRaises(ValueError):
                st.query({"max_price_atomic": bad})


class HttpBase(unittest.TestCase):
    def setUp(self):
        self.state = idx.IndexerState(trusted_sellers={"s1"})
        self.srv = idx.DiscoveryIndexerServer(("127.0.0.1", 0), state=self.state, admin_token="secret-token")
        self.port = self.srv.server_address[1]
        self.th = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.th.start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.th.join(timeout=5)

    def raw(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            r = conn.getresponse()
            data = r.read()
            return r.status, data
        finally:
            conn.close()

    def post_json(self, path, obj, extra=None):
        body = json.dumps(obj).encode()
        h = {"Content-Type": "application/json", "Content-Length": str(len(body)),
             "Authorization": "Bearer secret-token"}
        if extra:
            h.update(extra)
        return self.raw("POST", path, body=body, headers=h)


class TestHttp(HttpBase):
    def test_announce(self):
        s, d = self.raw("GET", "/api/v1/announce")
        self.assertEqual(s, 200)
        o = json.loads(d)
        self.assertEqual(o["type"], "RelayAnnouncement")
        self.assertLessEqual(o["curator_fee_bps"], 250)
        self.assertEqual(o["paid_ad_slots"], 0)
        self.assertTrue(o["supported_shards"])

    def test_ingest_and_query_http(self):
        listing = {"listing_id": "a", "seller": "s1", "title": "Red Widget", "category": "widgets",
                   "price_atomic": 500, "gtin14": "00012345600012", "zip3": "902", "geohash": "9q8yy", "revision": 1}
        s, d = self.post_json("/api/v1/ingest", {"listings": [listing]})
        self.assertEqual(s, 200, d)
        s, d = self.post_json("/api/v1/query", {"keyword": "widget", "limit": 5})
        self.assertEqual(s, 200)
        self.assertEqual(json.loads(d)["results"][0]["listing_id"], "a")

    def test_negative_content_length(self):
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        try:
            sock.sendall(b"POST /api/v1/query HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: -1\r\nConnection: close\r\n\r\n")
            resp = sock.recv(4096)
            self.assertIn(b"400", resp)
        finally:
            sock.close()

    def test_missing_content_length_411(self):
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        try:
            sock.sendall(b"POST /api/v1/query HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n")
            resp = sock.recv(4096)
            self.assertIn(b"411", resp)
        finally:
            sock.close()

    def test_duplicate_content_length_and_transfer_encoding(self):
        body = b"{}"
        s, _ = self.raw("POST", "/api/v1/query", body=body,
                        headers={"Content-Type": "application/json", "Content-Length": "2",
                                 "Transfer-Encoding": "chunked", "Authorization": "Bearer secret-token"})
        self.assertIn(s, (400, 501))
        # duplicate via raw socket
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        try:
            sock.sendall(b"POST /api/v1/query HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 2\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
            self.assertIn(b"400", sock.recv(4096))
        finally:
            sock.close()

    def test_nan_and_wrong_content_type_and_oversize(self):
        body = b'{"keyword": NaN}'
        s, _ = self.raw("POST", "/api/v1/query", body=body,
                        headers={"Content-Type": "application/json", "Content-Length": str(len(body))})
        self.assertEqual(s, 400)
        body = b"{}"
        s, _ = self.raw("POST", "/api/v1/query", body=body,
                        headers={"Content-Type": "text/plain", "Content-Length": "2"})
        self.assertEqual(s, 415)
        big = b" " * (idx.MAX_BODY_BYTES + 1)
        s, _ = self.raw("POST", "/api/v1/query", body=b"{}",
                        headers={"Content-Type": "application/json", "Content-Length": str(len(big))})
        self.assertEqual(s, 413)

    def test_csrf_and_auth(self):
        body = json.dumps({"listings": []}).encode()
        s, _ = self.raw("POST", "/api/v1/ingest", body=body,
                        headers={"Content-Type": "application/json", "Content-Length": str(len(body)),
                                 "Authorization": "Bearer secret-token", "Origin": "https://evil.example"})
        self.assertEqual(s, 403)
        s, _ = self.raw("POST", "/api/v1/ingest", body=body,
                        headers={"Content-Type": "application/json", "Content-Length": str(len(body)),
                                 "Authorization": "Bearer wrong", "Sec-Fetch-Site": "same-origin"})
        self.assertEqual(s, 403)
        # query limit clamped to 100
        s, d = self.post_json("/api/v1/query", {"limit": 500})
        self.assertEqual(s, 200)
        self.assertIn("results", json.loads(d))

    def test_concurrent_queries(self):
        errors = []

        def work():
            try:
                s, _ = self.post_json("/api/v1/query", {"limit": 1})
                if s != 200:
                    errors.append(s)
            except Exception as e:  # noqa
                errors.append(e)

        threads = [threading.Thread(target=work) for _ in range(20)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
        self.assertEqual(errors, [])


class TestTeardown(unittest.TestCase):
    def test_clean_server_close(self):
        srv = idx.DiscoveryIndexerServer(("127.0.0.1", 0))
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        port = srv.server_address[1]
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        conn.request("GET", "/api/v1/announce")
        r = conn.getresponse()
        self.assertEqual(r.status, 200)
        r.read()
        conn.close()
        srv.shutdown()
        srv.server_close()
        th.join(timeout=5)
        self.assertFalse(th.is_alive())


if __name__ == "__main__":
    unittest.main()
