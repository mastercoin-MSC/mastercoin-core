#!/usr/bin/env python3
"""Tests for discovery indexer. Run:
python3 -W error::ResourceWarning -m unittest -v contrib/mastercoin/discovery-indexer/test_discovery_indexer.py
"""
from __future__ import annotations

import hashlib
import http.client
import json
import socket
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import catalog_crawler as cc  # noqa: E402
import indexer_node as idx  # noqa: E402

PUB = "ab" * 32
PUB2 = "cd" * 32
VALID_GTIN = "00012345600012"
ONION_V3 = "a" * 56 + ".onion"
CATALOG_PATH = "/.well-known/mastercoin-catalog.json"


def make_manifest(items=None, revision=1, pub=PUB, catalog_url=None):
    items = items if items is not None else [{"gtin14": VALID_GTIN, "title": "Widget"}]
    m = {
        "version": 1,
        "merchant_pubkey": pub,
        "revision": revision,
        "item_count": len(items),
        "published_at_unix": 1000,
        "expires_at_unix": 2000,
        "merkle_root": cc.compute_merkle_root(items),
        "items": items,
    }
    if catalog_url is not None:
        m["catalog_url"] = catalog_url
    return m


def signed_listing(lid="l1", seller="seller-unverified", **kw):
    base = {
        "listing_id": lid,
        "seller": seller,
        "title": "Red Widget",
        "category": "widgets",
        "price_atomic": 500,
        "gtin14": VALID_GTIN,
        "zip3": "902",
        "geohash": "9q8yy",
        "revision": 1,
    }
    base.update(kw)
    base["signature"] = "sig-" + lid  # raw signed object passed through opaquely
    base["pow_nonce"] = idx.find_pow(base)
    return base


class TestSsrf(unittest.TestCase):
    def test_reject_private_ip_https(self):
        for u in (
            f"https://192.168.1.1{CATALOG_PATH}",
            f"https://10.0.0.5{CATALOG_PATH}",
            f"https://172.16.0.1{CATALOG_PATH}",
        ):
            with self.assertRaises(cc.SsrfError):
                cc.validate_url(u)

    def test_reject_loopback_and_linklocal(self):
        for u in (
            f"https://127.0.0.1{CATALOG_PATH}",
            f"https://169.254.1.1{CATALOG_PATH}",
            f"http://127.0.0.1{CATALOG_PATH}",
        ):
            with self.assertRaises(cc.SsrfError):
                cc.validate_url(u)

    def test_reject_cgnat_and_ipv6_ula(self):
        for u in (
            f"https://100.64.0.1{CATALOG_PATH}",
            f"https://[fd00::1]{CATALOG_PATH}",
            f"https://[::1]{CATALOG_PATH}",
            f"https://[fe80::1]{CATALOG_PATH}",
            f"https://[::ffff:127.0.0.1]{CATALOG_PATH}",
        ):
            with self.assertRaises(cc.SsrfError):
                cc.validate_url(u)

    def test_reject_http_clearnet_and_raw_ip(self):
        with self.assertRaises(cc.SsrfError):
            cc.validate_url(f"http://example.com{CATALOG_PATH}")
        with self.assertRaises(cc.SsrfError):
            cc.validate_url(f"https://8.8.8.8{CATALOG_PATH}")

    def test_reject_alt_ipv4_and_local_hostnames(self):
        bad_hosts = (
            "0x7f.0.0.1",
            "0177.0.0.1",
            "127.1",
            "10.1",
            "2130706433",
            "0x7f000001",
            "localhost",
            "sub.localhost",
            "a.b.localhost",
            "printer.local",
            "api.internal",
            "router.lan",
            "nas.home",
            "box.home.arpa",
            "corp.intranet",
            "Example.COM",
            "example.com.",
            "-bad.example.com",
            "bad-.example.com",
        )
        for host in bad_hosts:
            with self.subTest(host=host):
                with self.assertRaises(cc.SsrfError):
                    cc.validate_url(f"https://{host}{CATALOG_PATH}")

    def test_reject_userinfo_and_at_in_netloc(self):
        for u in (
            f"https://@example.com{CATALOG_PATH}",
            f"https://:@example.com{CATALOG_PATH}",
            f"https://user:pass@example.com{CATALOG_PATH}",
            f"https://127.0.0.1@example.com{CATALOG_PATH}",
        ):
            with self.subTest(u=u):
                with self.assertRaises(cc.SsrfError):
                    cc.validate_url(u)

    def test_reject_path_traversal_and_non_catalog_paths(self):
        for bad_path in (
            "/x",
            "/catalog",
            "/.well-known/mastercoin-catalog/../secret.json",
            "/.well-known/mastercoin-catalog/%2e%2e/secret.json",
            "/.well-known/mastercoin-catalog/%2fsecret.json",
            "/.well-known/mastercoin-catalog/%5csecret.json",
            "/.well-known/mastercoin-catalog//shard.json",
            "/.well-known/mastercoin-catalog\\shard.json",
            "/.well-known/mastercoin-catalog/sub/shard.json",
            "/.well-known/mastercoin-catalog/.hidden.json",
            "/.well-known/mastercoin-catalog.json?x=1",
            "/.well-known/mastercoin-catalog.json#frag",
        ):
            with self.subTest(bad_path=bad_path):
                with self.assertRaises(cc.SsrfError):
                    cc.validate_url(f"https://example.com{bad_path}")

        # Valid sub-catalog path allowed
        good = "https://example.com/.well-known/mastercoin-catalog/shard-01.json"
        self.assertEqual(cc.validate_url(good), good)

    def test_port_validation_clearnet_and_onion(self):
        self.assertEqual(
            cc.validate_url(f"https://example.com:8443{CATALOG_PATH}"),
            f"https://example.com:8443{CATALOG_PATH}",
        )
        for bad in (
            f"https://example.com:0{CATALOG_PATH}",
            f"https://example.com:65536{CATALOG_PATH}",
            f"https://example.com:00443{CATALOG_PATH}",
            f"https://example.com:abc{CATALOG_PATH}",
            f"https://example.com:{CATALOG_PATH}",
            f"http://{ONION_V3}{CATALOG_PATH}",  # portless .onion rejected
            f"http://{ONION_V3}:0{CATALOG_PATH}",
            f"http://{ONION_V3}:08080{CATALOG_PATH}",
            f"http://{ONION_V3}:99999{CATALOG_PATH}",
            f"http://{'a' * 16}.onion:80{CATALOG_PATH}",  # Tor v2 rejected
            f"http://{'a' * 55}.onion:8080{CATALOG_PATH}",
            f"http://{'A' * 56}.onion:8080{CATALOG_PATH}",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(cc.SsrfError):
                    cc.validate_url(bad)

        good_onion = f"http://{ONION_V3}:8080{CATALOG_PATH}"
        self.assertEqual(cc.validate_url(good_onion), good_onion)

    def test_allow_https_and_loopback_flag(self):
        u = f"https://example.com{CATALOG_PATH}"
        self.assertEqual(cc.validate_url(u), u)
        self.assertEqual(
            cc.validate_url(f"https://127.0.0.1{CATALOG_PATH}", allow_loopback_for_tests=True),
            f"https://127.0.0.1{CATALOG_PATH}",
        )

    def test_fetch_manifest_blocks_redirects_live(self):
        class RedirectHandler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                self.send_response(302)
                self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()

        srv = ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            url = f"http://127.0.0.1:{srv.server_address[1]}{CATALOG_PATH}"
            with self.assertRaises(cc.SsrfError) as ctx:
                cc.fetch_manifest(url, allow_loopback_for_tests=True, timeout=5)
            self.assertIn("redirects disabled", str(ctx.exception))
        finally:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=5)

    def test_fetch_manifest_live_loopback_success_and_dns_pinning(self):
        manifest_bytes = json.dumps(make_manifest()).encode("utf-8")

        class OkHandler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(manifest_bytes)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(manifest_bytes)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), OkHandler)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            url = f"http://127.0.0.1:{srv.server_address[1]}{CATALOG_PATH}"
            parsed = cc.fetch_manifest(url, allow_loopback_for_tests=True, timeout=5)
            self.assertEqual(parsed["item_count"], 1)
        finally:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=5)

    def test_fetch_manifest_blocks_dns_private_cgnat_and_ipv4_mapped_ipv6(self):
        blocked_ips = (
            ("127.0.0.1", socket.AF_INET),
            ("10.0.0.1", socket.AF_INET),
            ("172.16.0.1", socket.AF_INET),
            ("192.168.1.1", socket.AF_INET),
            ("169.254.169.254", socket.AF_INET),
            ("100.64.0.1", socket.AF_INET),
            ("0.0.0.0", socket.AF_INET),
            ("::1", socket.AF_INET6),
            ("fd00::1", socket.AF_INET6),
            ("fe80::1", socket.AF_INET6),
            ("::ffff:127.0.0.1", socket.AF_INET6),
            ("::ffff:10.0.0.1", socket.AF_INET6),
            ("::ffff:100.64.0.1", socket.AF_INET6),
        )
        url = f"https://merchant.example{CATALOG_PATH}"
        for ip, fam in blocked_ips:
            with self.subTest(ip=ip):
                def _resolver(host, port, _ip=ip, _fam=fam):
                    return [(_fam, socket.SOCK_STREAM, 6, "", (_ip, port))]

                with self.assertRaises(cc.SsrfError):
                    cc.fetch_manifest(url, resolver=_resolver)

        # Mixed public + private DNS records MUST still fail closed!
        def _mixed_resolver(host, port):
            return [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.2", port)),
            ]

        with self.assertRaises(cc.SsrfError):
            cc.fetch_manifest(url, resolver=_mixed_resolver)


class TestManifest(unittest.TestCase):
    def test_valid_manifest_and_rfc9162_merkle(self):
        m = make_manifest()
        self.assertEqual(cc.validate_manifest(m)["item_count"], 1)
        self.assertTrue(cc.verify_merkle_root(m["items"], m["merkle_root"]))

        # RFC 9162 domain separation & non-padded odd-leaf split (no odd-tail duplication!)
        self.assertEqual(cc.merkle_leaf(b"abc"), hashlib.sha256(b"\x00abc").digest())
        r3 = cc.compute_merkle_root(["a", "b", "c"])
        r4_dup = cc.compute_merkle_root(["a", "b", "c", "c"])
        self.assertNotEqual(r3, r4_dup)

        # Leaf/node second-preimage resistance
        la = cc.merkle_leaf("a")
        lb = cc.merkle_leaf("b")
        self.assertNotEqual(
            cc.compute_merkle_root(["a", "b"]),
            cc.compute_merkle_root([la + lb]),
        )

    def test_merkle_mismatch(self):
        m = make_manifest()
        m["merkle_root"] = "0" * 64
        with self.assertRaises(cc.ManifestError):
            cc.validate_manifest(m)

    def test_version_and_bounds(self):
        m = make_manifest()
        m["version"] = 2
        with self.assertRaises(cc.ManifestError):
            cc.validate_manifest(m)
        m = make_manifest()
        m["item_count"] = 0
        with self.assertRaises(cc.ManifestError):
            cc.validate_manifest(m)
        m = make_manifest()
        m["expires_at_unix"] = 1000
        with self.assertRaises(cc.ManifestError):
            cc.validate_manifest(m)

    def test_legitimate_bool_in_items_allowed_but_bool_in_numeric_fields_rejected(self):
        m = make_manifest(items=[{"gtin14": VALID_GTIN, "title": "Widget", "in_stock": True, "price_atomic": 100}])
        validated = cc.validate_manifest(m)
        self.assertTrue(validated["items"][0]["in_stock"])

        # bool in numeric fields must fail
        for field in ("version", "revision", "item_count", "published_at_unix", "expires_at_unix"):
            bad = make_manifest()
            bad[field] = True
            with self.assertRaises(cc.ManifestError):
                cc.validate_manifest(bad)

        bad_item = make_manifest(items=[{"gtin14": VALID_GTIN, "title": "W", "price_atomic": True}])
        with self.assertRaises(cc.ManifestError):
            cc.validate_manifest(bad_item)

    def test_monotonic_revision_and_origin_hijack_tracker(self):
        tr = cc.RevisionTracker()
        url1 = f"https://shop.example{CATALOG_PATH}"
        url1_port443 = f"https://shop.example:443/.well-known/mastercoin-catalog/sub.json"
        cc.validate_manifest(make_manifest(revision=2, pub=PUB, catalog_url=url1), tracker=tr)
        with self.assertRaises(cc.ManifestError):
            cc.validate_manifest(make_manifest(revision=2, pub=PUB, catalog_url=url1), tracker=tr)
        with self.assertRaises(cc.ManifestError):
            cc.validate_manifest(make_manifest(revision=1, pub=PUB, catalog_url=url1), tracker=tr)
        # Different merchant claiming same origin (even via :443 alias) MUST fail!
        with self.assertRaises(cc.ManifestError):
            cc.validate_manifest(make_manifest(revision=1, pub=PUB2, catalog_url=url1), tracker=tr)
        with self.assertRaises(cc.ManifestError):
            cc.validate_manifest(make_manifest(revision=1, pub=PUB2, catalog_url=url1_port443), tracker=tr)
        # Same merchant advancing revision on same origin succeeds
        cc.validate_manifest(make_manifest(revision=3, pub=PUB, catalog_url=url1_port443), tracker=tr)
        self.assertEqual(tr.last(PUB), 3)

    def test_oversize_nan_depth_and_control_char(self):
        with self.assertRaises(cc.ManifestError):
            cc.parse_manifest_bytes(b"x" * (cc.MAX_MANIFEST_BYTES + 1))
        with self.assertRaises(cc.ManifestError):
            cc.parse_manifest_bytes(b'{"a": NaN}')
        deep = b"[" * 40 + b"1" + b"]" * 40
        with self.assertRaises(cc.ManifestError):
            cc.parse_manifest_bytes(deep)
        raw = json.dumps(make_manifest()).encode().replace(b'"Widget"', b'"Wi\\u0001dget"')
        with self.assertRaises(cc.ManifestError):
            cc.parse_manifest_bytes(raw)

    def test_gtin14_gs1_mod10_and_shard(self):
        expect = hashlib.sha256(b"Mastercoin/GtinShard/v1\0" + VALID_GTIN.encode()).digest()[0]
        self.assertEqual(cc.gtin_shard_bucket(VALID_GTIN), expect)
        self.assertTrue(0 <= cc.gtin_shard_bucket(VALID_GTIN) <= 255)
        self.assertEqual(cc.gtin_shard_bucket(VALID_GTIN), cc.gtin_shard_bucket(VALID_GTIN))
        for bad in (
            "123",
            "00000000000000",   # all-zero rejected
            "00012345600013",   # invalid GS1 check digit
            "00012345600010",   # invalid GS1 check digit
            "０００１２３４５６０００１２",  # non-ASCII digits
            "00012345600012\n",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(cc.ManifestError):
                    cc.validate_gtin14(bad)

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
    def test_tombstone_convergence_and_cross_seller_isolation(self):
        st = idx.IndexerState(trusted_sellers={"s1", "s2"})
        st.ingest_listing({"listing_id": "l1", "seller": "s1", "title": "S1 Item", "revision": 10})
        st.ingest_listing({"listing_id": "l1", "seller": "s2", "title": "S2 Item", "revision": 2})

        # Missing seller on tombstone rejected
        with self.assertRaises(ValueError):
            st.ingest_tombstone({"type": "SoldOut", "listing_id": "l1", "revision": 11})

        # Cross-seller tombstone DoS blocked: s2 tombstone does NOT delete s1's ("s1", "l1")!
        st.ingest_tombstone({"type": "Delisted", "seller": "s2", "listing_id": "l1", "revision": 3})
        self.assertIn(("s1", "l1"), st.listings)
        self.assertNotIn(("s2", "l1"), st.listings)

        # Lower-revision tombstone MUST NOT delete higher-revision listing (rev 1 vs rev 10)!
        with self.assertRaises(ValueError):
            st.ingest_tombstone({"type": "SoldOut", "seller": "s1", "listing_id": "l1", "revision": 1})
        self.assertIn(("s1", "l1"), st.listings)

        # Valid rev 12 tombstone deletes s1's listing
        st.ingest_tombstone({"type": "SoldOut", "seller": "s1", "listing_id": "l1", "revision": 12})
        self.assertNotIn(("s1", "l1"), st.listings)

        # Lower/equal revision tombstone rejected and does not regress
        with self.assertRaises(ValueError):
            st.ingest_tombstone({"type": "Delisted", "seller": "s1", "listing_id": "l1", "revision": 11})
        self.assertEqual(st.tombstones[("s1", "l1")]["revision"], 12)
        self.assertEqual(st.tombstones[("s1", "l1")]["type"], "SoldOut")

        # Resurrection at <= tombstone revision rejected
        with self.assertRaises(ValueError):
            st.ingest_listing({"listing_id": "l1", "seller": "s1", "title": "Zombie", "revision": 12})
        self.assertNotIn(("s1", "l1"), st.listings)

        # Re-listing at strictly higher revision succeeds
        st.ingest_listing({"listing_id": "l1", "seller": "s1", "title": "Restocked", "revision": 13})
        self.assertIn(("s1", "l1"), st.listings)

    def test_cross_seller_listing_takeover_and_revision_downgrade(self):
        st = idx.IndexerState(trusted_sellers={"s1", "s2"})
        st.ingest_listing({"listing_id": "shared-id", "seller": "s1", "title": "Alice", "revision": 2})
        # s2 ingesting same listing_id creates its own ("s2", "shared-id") without overwriting s1!
        st.ingest_listing({"listing_id": "shared-id", "seller": "s2", "title": "Bob", "revision": 1})
        self.assertEqual(st.listings[("s1", "shared-id")]["title"], "Alice")
        self.assertEqual(st.listings[("s2", "shared-id")]["title"], "Bob")

        # Revision downgrade / equal revision for same (seller, listing_id) rejected!
        with self.assertRaises(ValueError):
            st.ingest_listing({"listing_id": "shared-id", "seller": "s1", "title": "Downgrade", "revision": 2})
        with self.assertRaises(ValueError):
            st.ingest_listing({"listing_id": "shared-id", "seller": "s1", "title": "Downgrade", "revision": 1})

    def test_unverified_quota_pow_updates_and_replay_protection(self):
        st = idx.IndexerState()
        l0 = signed_listing(lid="u0", revision=1)
        st.ingest_listing(l0)
        for i in range(1, idx.MAX_UNVERIFIED_PER_SELLER):
            st.ingest_listing(signed_listing(lid=f"u{i}"))
        with self.assertRaises(ValueError):
            st.ingest_listing(signed_listing(lid="u-overflow"))

        # Unverified seller CANNOT skip PoW on updates!
        update_no_pow = {"listing_id": "u0", "seller": "seller-unverified", "title": "Updated", "revision": 2}
        with self.assertRaises(ValueError):
            st.ingest_listing(update_no_pow)

        # Unverified update WITH fresh valid PoW succeeds without violating quota
        update_with_pow = signed_listing(lid="u0", seller="seller-unverified", title="Updated", revision=2)
        st.ingest_listing(update_with_pow)
        self.assertEqual(st.listings[("seller-unverified", "u0")]["revision"], 2)

        # Exact PoW stamp replay ALWAYS fails closed (even on fresh state after consuming stamp)
        st_replay = idx.IndexerState()
        item = signed_listing(lid="rep1", seller="newbie", revision=1, pow_epoch=1)
        st_replay.ingest_listing(item)
        # Even if deleted via higher-rev tombstone? Simulate exact stamp check via direct replay:
        with self.assertRaises(ValueError):
            st_replay.ingest_listing(item)
        # And even if listing is removed from st_replay.listings, the consumed PoW stamp blocks replay!
        st_replay.listings.pop(("newbie", "rep1"))
        with self.assertRaises(ValueError):
            st_replay.ingest_listing(item)

        # Monotonic epoch pruning rejects old epochs
        pruned = st_replay.advance_min_epoch(2)
        self.assertEqual(pruned, 1)
        old_epoch_item = signed_listing(lid="rep2", seller="newbie", revision=1, pow_epoch=1)
        with self.assertRaises(ValueError):
            st_replay.ingest_listing(old_epoch_item)

        # Without PoW rejected
        st2 = idx.IndexerState()
        bad = {"listing_id": "x1", "seller": "newbie", "title": "Y"}
        with self.assertRaises(ValueError):
            st2.ingest_listing(bad)

    def test_origin_hijack_and_atomic_manifest_rollback(self):
        st = idx.IndexerState(trusted_sellers={PUB, PUB2})
        url = f"https://merchant.example{CATALOG_PATH}"
        m1 = make_manifest(
            items=[{"listing_id": "m1-a", "title": "Good", "gtin14": VALID_GTIN, "revision": 1}],
            revision=1,
            pub=PUB,
            catalog_url=url,
        )
        res = st.ingest_manifest(m1)
        self.assertEqual(res["listings_ingested"], 1)

        # Cross-merchant origin hijack rejected!
        m_hijack = make_manifest(
            items=[{"listing_id": "h1", "title": "Hijack", "gtin14": VALID_GTIN, "revision": 1}],
            revision=1,
            pub=PUB2,
            catalog_url=f"https://merchant.example:443{CATALOG_PATH}",
        )
        with self.assertRaises(ValueError):
            st.ingest_manifest(m_hijack)
        self.assertNotIn(PUB2, st.manifest_revisions)
        self.assertEqual(st.origin_owners["https://merchant.example"], PUB)

        # Atomic rollback: item 1 is valid, item 2 fails (seller mismatch / bad revision)
        # -> NOTHING mutates (manifest_revisions stays at 1, item 1 is NOT inserted)!
        m_partial = make_manifest(
            items=[
                {"listing_id": "m2-ok", "title": "Should Rollback", "gtin14": VALID_GTIN, "revision": 1},
                {"listing_id": "m2-bad", "seller": PUB2, "title": "Spoofed Seller", "revision": 1},
            ],
            revision=2,
            pub=PUB,
            catalog_url=url,
        )
        with self.assertRaises(ValueError):
            st.ingest_manifest(m_partial)
        self.assertEqual(st.manifest_revisions[PUB], 1)
        self.assertNotIn((PUB, "m2-ok"), st.listings)

    def test_bounded_collections_non_list_payloads_and_query_deepcopy(self):
        st = idx.IndexerState(trusted_sellers={"s1"}, max_total_listings=2, max_total_tombstones=1)
        st.ingest_listing({"listing_id": "a", "seller": "s1", "title": "A", "meta": {"tags": ["x"]}, "revision": 1})
        st.ingest_listing({"listing_id": "b", "seller": "s1", "title": "B", "revision": 1})
        with self.assertRaises(ValueError):
            st.ingest_listing({"listing_id": "c", "seller": "s1", "title": "C", "revision": 1})

        # Deep copy from query() prevents caller mutation of internal state
        qres = st.query({})
        qres["results"][0]["meta"]["tags"].append("MUTATED")
        self.assertEqual(st.listings[("s1", "a")]["meta"]["tags"], ["x"])

        # Non-list listings / tombstones rejected
        with self.assertRaises(ValueError):
            st.ingest({"listings": "not-a-list"})
        with self.assertRaises(ValueError):
            st.ingest({"tombstones": {"bad": True}})

        # Tombstone cap enforced
        st.ingest_tombstone({"type": "SoldOut", "seller": "s1", "listing_id": "a", "revision": 2})
        with self.assertRaises(ValueError):
            st.ingest_tombstone({"type": "SoldOut", "seller": "s1", "listing_id": "b", "revision": 2})

        # Control chars in keyword/category rejected
        with self.assertRaises(ValueError):
            st.query({"keyword": "bad\x00kw"})
        with self.assertRaises(ValueError):
            st.query({"category": "bad\ncat"})

    def test_query_filters_and_price_bound(self):
        st = idx.IndexerState(trusted_sellers={"s1"})
        st.ingest_listing({
            "listing_id": "a", "seller": "s1", "title": "Red Widget", "category": "widgets",
            "price_atomic": 500, "gtin14": VALID_GTIN, "zip3": "902", "geohash": "9q8yy", "revision": 1,
        })
        self.assertEqual(len(st.query({"keyword": "red"})["results"]), 1)
        self.assertEqual(len(st.query({"zip3": "902"})["results"]), 1)
        self.assertEqual(len(st.query({"geohash": "9q8"})["results"]), 1)
        self.assertEqual(len(st.query({"gtin14": VALID_GTIN})["results"]), 1)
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
            hdrs = dict((k.lower(), v) for k, v in r.getheaders())
            return r.status, data, hdrs
        finally:
            conn.close()

    def post_json(self, path, obj, extra=None):
        body = json.dumps(obj).encode()
        h = {
            "Content-Type": "application/json",
            "Content-Length": str(len(body)),
            "Authorization": "Bearer secret-token",
        }
        if extra:
            h.update(extra)
        s, d, _ = self.raw("POST", path, body=body, headers=h)
        return s, d


class TestHttp(HttpBase):
    def test_announce_and_security_headers(self):
        s, d, hdrs = self.raw("GET", "/api/v1/announce")
        self.assertEqual(s, 200)
        self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
        self.assertEqual(hdrs.get("x-frame-options"), "DENY")
        self.assertEqual(hdrs.get("referrer-policy"), "no-referrer")
        o = json.loads(d)
        self.assertEqual(o["type"], "RelayAnnouncement")
        self.assertLessEqual(o["curator_fee_bps"], 250)
        self.assertEqual(o["paid_ad_slots"], 0)
        self.assertTrue(o["supported_shards"])

    def test_ingest_and_query_http_with_utf8_charset(self):
        listing = {
            "listing_id": "a", "seller": "s1", "title": "Red Widget", "category": "widgets",
            "price_atomic": 500, "gtin14": VALID_GTIN, "zip3": "902", "geohash": "9q8yy", "revision": 1,
        }
        s, d = self.post_json(
            "/api/v1/ingest",
            {"listings": [listing]},
            extra={"Content-Type": "application/json; charset=utf-8"},
        )
        self.assertEqual(s, 200, d)
        s, d = self.post_json("/api/v1/query", {"keyword": "widget", "limit": 5})
        self.assertEqual(s, 200)
        self.assertEqual(json.loads(d)["results"][0]["listing_id"], "a")

    def test_negative_content_length(self):
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        try:
            sock.sendall(
                b"POST /api/v1/query HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                b"Content-Type: application/json\r\nContent-Length: -1\r\nConnection: close\r\n\r\n"
            )
            resp = sock.recv(4096)
            self.assertIn(b"400", resp)
            self.assertIn(b"Connection: close", resp)
        finally:
            sock.close()

    def test_missing_content_length_411(self):
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        try:
            sock.sendall(
                b"POST /api/v1/query HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                b"Content-Type: application/json\r\nConnection: close\r\n\r\n"
            )
            resp = sock.recv(4096)
            self.assertIn(b"411", resp)
            self.assertIn(b"Connection: close", resp)
        finally:
            sock.close()

    def test_duplicate_content_length_and_transfer_encoding(self):
        body = b"{}"
        s, _, hdrs = self.raw(
            "POST",
            "/api/v1/query",
            body=body,
            headers={
                "Content-Type": "application/json",
                "Content-Length": "2",
                "Transfer-Encoding": "chunked",
                "Authorization": "Bearer secret-token",
            },
        )
        self.assertIn(s, (400, 501))
        self.assertEqual(hdrs.get("connection"), "close")
        # duplicate Content-Length via raw socket
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        try:
            sock.sendall(
                b"POST /api/v1/query HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n"
                b"Content-Length: 2\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
            )
            resp = sock.recv(4096)
            self.assertIn(b"400", resp)
            self.assertIn(b"Connection: close", resp)
        finally:
            sock.close()

    def test_http11_keepalive_request_smuggling_blocked(self):
        """An error response with unread body MUST close the connection so pipelined requests never run."""
        smuggled_body = json.dumps({
            "listings": [{"listing_id": "smuggled", "seller": "s1", "title": "Pwned", "revision": 1}]
        }).encode("utf-8")
        smuggled_req = (
            b"POST /api/v1/ingest HTTP/1.1\r\n"
            + f"Host: 127.0.0.1:{self.port}\r\n".encode("ascii")
            + b"Authorization: Bearer secret-token\r\n"
            + b"Content-Type: application/json\r\n"
            + f"Content-Length: {len(smuggled_body)}\r\n\r\n".encode("ascii")
            + smuggled_body
        )
        # First request fails with 415 BEFORE reading body; its claimed body IS the smuggled request!
        first_req = (
            b"POST /api/v1/query HTTP/1.1\r\n"
            + f"Host: 127.0.0.1:{self.port}\r\n".encode("ascii")
            + b"Content-Type: text/plain\r\n"
            + f"Content-Length: {len(smuggled_req)}\r\n".encode("ascii")
            + b"Connection: keep-alive\r\n\r\n"
            + smuggled_req
        )
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        try:
            sock.sendall(first_req)
            chunks = []
            while True:
                data = sock.recv(4096)
                if not data:
                    break
                chunks.append(data)
            resp = b"".join(chunks)
            self.assertIn(b"HTTP/1.1 415", resp)
            self.assertIn(b"Connection: close", resp)
            # Only ONE HTTP response received and smuggled listing was NEVER ingested!
            self.assertEqual(resp.count(b"HTTP/1.1 "), 1)
            self.assertNotIn(("s1", "smuggled"), self.state.listings)
        finally:
            sock.close()

    def test_nan_wrong_content_type_unsupported_methods_and_oversize(self):
        body = b'{"keyword": NaN}'
        s, _, _ = self.raw(
            "POST",
            "/api/v1/query",
            body=body,
            headers={"Content-Type": "application/json", "Content-Length": str(len(body))},
        )
        self.assertEqual(s, 400)
        s, _, _ = self.raw(
            "POST",
            "/api/v1/query",
            body=b"{}",
            headers={"Content-Type": "text/plain", "Content-Length": "2"},
        )
        self.assertEqual(s, 415)
        s, _, _ = self.raw(
            "POST",
            "/api/v1/query",
            body=b"{}",
            headers={"Content-Type": "application/json; charset=latin-1", "Content-Length": "2"},
        )
        self.assertEqual(s, 415)
        big = b" " * (idx.MAX_BODY_BYTES + 1)
        s, _, hdrs = self.raw(
            "POST",
            "/api/v1/query",
            body=b"{}",
            headers={"Content-Type": "application/json", "Content-Length": str(len(big))},
        )
        self.assertEqual(s, 413)
        self.assertEqual(hdrs.get("connection"), "close")

        for method in ("PUT", "DELETE", "PATCH", "OPTIONS"):
            s, _, hdrs = self.raw(method, "/api/v1/ingest")
            self.assertEqual(s, 405)
            self.assertEqual(hdrs.get("connection"), "close")

    def test_non_ascii_auth_returns_403_not_typeerror(self):
        body = json.dumps({"listings": []}).encode("utf-8")
        # Send raw Latin-1 non-ASCII Bearer token over TCP socket
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        try:
            req = (
                b"POST /api/v1/ingest HTTP/1.1\r\n"
                + f"Host: 127.0.0.1:{self.port}\r\n".encode("ascii")
                + b"Authorization: Bearer caf\xe9\r\n"
                + b"Content-Type: application/json\r\n"
                + f"Content-Length: {len(body)}\r\n".encode("ascii")
                + b"Connection: close\r\n\r\n"
                + body
            )
            sock.sendall(req)
            resp = sock.recv(4096)
            self.assertIn(b"HTTP/1.1 403", resp)
            self.assertIn(b"Connection: close", resp)
        finally:
            sock.close()

    def test_csrf_bypasses_and_auth(self):
        body = json.dumps({"listings": []}).encode()
        # Cross-origin rejected
        s, _, _ = self.raw(
            "POST",
            "/api/v1/ingest",
            body=body,
            headers={
                "Content-Type": "application/json",
                "Content-Length": str(len(body)),
                "Authorization": "Bearer secret-token",
                "Origin": "https://evil.example",
            },
        )
        self.assertEqual(s, 403)

        # Origin with path/query/null rejected
        for bad_origin in (
            f"http://127.0.0.1:{self.port}/evil",
            f"http://127.0.0.1:{self.port}?x=1",
            f"http://127.0.0.1:{self.port}#f",
            "null",
            "",
        ):
            s, _, _ = self.raw(
                "POST",
                "/api/v1/ingest",
                body=body,
                headers={
                    "Content-Type": "application/json",
                    "Content-Length": str(len(body)),
                    "Authorization": "Bearer secret-token",
                    "Origin": bad_origin,
                },
            )
            self.assertEqual(s, 403, f"expected 403 for Origin={bad_origin!r}")

        # Empty Host + Origin CSRF bypass MUST fail!
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        try:
            sock.sendall(
                b"POST /api/v1/ingest HTTP/1.1\r\n"
                b"Host: \r\n"
                b"Origin: http://\r\n"
                b"Authorization: Bearer secret-token\r\n"
                b"Content-Type: application/json\r\n"
                + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii")
                + body
            )
            resp = sock.recv(4096)
            self.assertIn(b"403", resp)
        finally:
            sock.close()

        # Duplicate Origin / Sec-Fetch-Site / Content-Type rejected
        for dup_hdr in (
            f"Origin: http://127.0.0.1:{self.port}\r\nOrigin: https://evil.example\r\n",
            "Sec-Fetch-Site: same-origin\r\nSec-Fetch-Site: cross-site\r\n",
            "Content-Type: application/json\r\nContent-Type: text/plain\r\n",
        ):
            sock = socket.create_connection(("127.0.0.1", self.port), timeout=5)
            try:
                sock.sendall(
                    b"POST /api/v1/ingest HTTP/1.1\r\n"
                    + f"Host: 127.0.0.1:{self.port}\r\n".encode("ascii")
                    + dup_hdr.encode("ascii")
                    + b"Authorization: Bearer secret-token\r\n"
                    + (b"" if "Content-Type:" in dup_hdr else b"Content-Type: application/json\r\n")
                    + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii")
                    + body
                )
                resp = sock.recv(4096)
                self.assertTrue(b"403" in resp or b"400" in resp, resp)
            finally:
                sock.close()

        # Wrong token rejected
        s, _, _ = self.raw(
            "POST",
            "/api/v1/ingest",
            body=body,
            headers={
                "Content-Type": "application/json",
                "Content-Length": str(len(body)),
                "Authorization": "Bearer wrong",
                "Sec-Fetch-Site": "same-origin",
            },
        )
        self.assertEqual(s, 403)

        # query limit clamped to 100
        s, d = self.post_json("/api/v1/query", {"limit": 500})
        self.assertEqual(s, 200)
        self.assertIn("results", json.loads(d))

    def test_503_saturation_before_thread_spawn(self):
        srv = idx.DiscoveryIndexerServer(
            ("127.0.0.1", 0),
            max_concurrent=1,
            request_timeout=2.0,
        )
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        port = srv.server_address[1]
        s1 = None
        s2 = None
        try:
            # Hold the single semaphore slot open with an incomplete request
            s1 = socket.create_connection(("127.0.0.1", port), timeout=5)
            s1.sendall(b"GET /api/v1/announce HTTP/1.1\r\n")
            time.sleep(0.1)

            # Second connection immediately receives raw 503 + Connection: close
            s2 = socket.create_connection(("127.0.0.1", port), timeout=5)
            s2.sendall(f"GET /api/v1/announce HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode("ascii"))
            resp = s2.recv(4096)
            self.assertIn(b"HTTP/1.1 503 Service Unavailable", resp)
            self.assertIn(b"Connection: close", resp)
            self.assertIn(b"X-Content-Type-Options: nosniff", resp)
        finally:
            if s2 is not None:
                s2.close()
            if s1 is not None:
                s1.close()
            srv.shutdown()
            srv.server_close()
            th.join(timeout=5)

    def test_concurrent_queries(self):
        errors = []

        def work():
            try:
                s, _ = self.post_json("/api/v1/query", {"limit": 1})
                if s != 200:
                    errors.append(s)
            except Exception as e:  # noqa: BLE001
                errors.append(e)

        threads = [threading.Thread(target=work) for _ in range(20)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
        self.assertEqual(errors, [])


class TestLoopbackAndTeardown(unittest.TestCase):
    def test_is_loopback_bind_rejects_empty_and_wildcard(self):
        self.assertFalse(idx._is_loopback_bind(""))
        self.assertFalse(idx._is_loopback_bind("0.0.0.0"))
        self.assertFalse(idx._is_loopback_bind("::"))
        self.assertTrue(idx._is_loopback_bind("127.0.0.1"))
        self.assertTrue(idx._is_loopback_bind("127.0.0.2"))
        self.assertTrue(idx._is_loopback_bind("::1"))
        self.assertTrue(idx._is_loopback_bind("localhost"))

        srv_wild = idx.DiscoveryIndexerServer(("", 0))
        try:
            self.assertFalse(srv_wild.is_loopback_bind)
            self.assertTrue(srv_wild.read_only())
        finally:
            srv_wild.server_close()

    def test_clean_server_close(self):
        srv = idx.DiscoveryIndexerServer(("127.0.0.1", 0))
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        port = srv.server_address[1]
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        try:
            conn.request("GET", "/api/v1/announce")
            r = conn.getresponse()
            self.assertEqual(r.status, 200)
            r.read()
        finally:
            conn.close()
        srv.shutdown()
        srv.server_close()
        th.join(timeout=5)
        self.assertFalse(th.is_alive())


if __name__ == "__main__":
    unittest.main()
