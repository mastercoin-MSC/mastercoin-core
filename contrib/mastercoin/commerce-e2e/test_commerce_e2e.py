#!/usr/bin/env python3
"""Comprehensive End-to-End & Adversarial Commerce Integration Test Suite.

Zero external dependencies (Python 3 stdlib unittest + Node.js 22 built-ins).
Compatible with both `python3 -m pytest contrib/mastercoin/commerce-e2e/` and
`python3 -W error::ResourceWarning -m unittest discover -s contrib/mastercoin/commerce-e2e -v`.
"""
from __future__ import annotations

import copy
import hashlib
import json
import secrets
import sys
import tempfile
import time
import unittest
from pathlib import Path

E2E_DIR = Path(__file__).resolve().parent
if str(E2E_DIR) not in sys.path:
    sys.path.insert(0, str(E2E_DIR))

import run_commerce_e2e as e2e  # noqa: E402


class TestUnifiedCommerceE2E(unittest.TestCase):
    """Happy-path cross-component E2E and adversarial negative test cases."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.mods = e2e.load_components()
        cls.merchant_bridge = cls.mods["merchant_bridge"]
        cls.catalog_crawler = cls.mods["catalog_crawler"]
        cls.indexer_node = cls.mods["indexer_node"]
        cls.hub_node = cls.mods["hub_node"]
        cls.return_intake = cls.mods["return_intake"]
        cls.pubkeys = e2e.derive_demo_pubkeys()

    # ------------------------------------------------------------------
    # Happy-path E2E tests
    # ------------------------------------------------------------------

    def test_full_e2e_happy_path(self) -> None:
        """Full Wave 1-5 cross-component E2E pipeline succeeds end-to-end."""
        summary = e2e.run_e2e(zip3="902", verbose=False)
        self.assertTrue(summary["ok"])
        self.assertEqual(summary["stage1_merchant_bridge"]["accepted"], 3)
        self.assertEqual(summary["stage1_merchant_bridge"]["rejected"], 0)
        self.assertEqual(summary["stage1_merchant_bridge"]["freebay_active_listings"], 2)
        self.assertEqual(summary["stage1_merchant_bridge"]["draft_uris_verified"], 3)
        self.assertEqual(summary["stage2_discovery_indexer"]["paid_ad_slots"], 0)
        self.assertEqual(summary["stage2_discovery_indexer"]["initial_query_count"], 2)
        self.assertEqual(summary["stage2_discovery_indexer"]["post_tombstone_active_ids"], ["LOCK-TI-01"])
        self.assertEqual(summary["stage2_discovery_indexer"]["resurrection_http_status"], 400)
        self.assertEqual(summary["stage3_3pl_hub"]["remaining_stock_qty"], 11)
        self.assertEqual(summary["stage3_3pl_hub"]["sla_badge"], self.hub_node.BADGE_NAME)
        self.assertEqual(summary["stage3_3pl_hub"]["return_status"], "refund_authorized")
        self.assertTrue(summary["stage3_3pl_hub"]["return_mac_verified"])
        self.assertEqual(summary["stage4_classifieds_engine"]["mergedCount"], 2)
        self.assertEqual(summary["stage4_classifieds_engine"]["tombstonesApplied"], 1)
        self.assertTrue(summary["stage4_classifieds_engine"]["doorstepVerified"])

    def test_merchant_bridge_to_discovery_indexer_pipeline(self) -> None:
        """Merchant Bridge artifacts crawl over loopback HTTP into DiscoveryIndexerServer with GTIN sharding."""
        merchant_pk = self.pubkeys["merchant"]
        token = secrets.token_hex(16)
        with tempfile.TemporaryDirectory(prefix="mc_e2e_stage12_") as tmpdir:
            csv_path = Path(tmpdir) / "catalog.csv"
            csv_path.write_text(e2e.SAMPLE_SHOPIFY_CSV, encoding="utf-8")
            converted = self.merchant_bridge.convert(csv_path, "shopify", zip3="941", seller="bay-bikes")
            offers = converted["offers"]["offers"]

            for offer in offers:
                self.assertTrue(offer["is_draft"])
                self.assertFalse(offer["signed"])
                self.assertTrue(offer["pay_uri"].startswith("mastercoin-draft://pay?"))
                self.assertTrue(self.merchant_bridge.verify_draft_pay_uri(offer["pay_uri"]))

            manifest = e2e.build_well_known_manifest(
                self.catalog_crawler,
                offers=offers,
                merchant_pubkey=merchant_pk,
                zip3="941",
                geohash="9q8y",
                revision=1,
            )
            manifest_bytes = json.dumps(manifest, allow_nan=False).encode("utf-8")
            tracker = self.catalog_crawler.RevisionTracker()

            with e2e.start_merchant_catalog_server(manifest_bytes) as (catalog_url, _):
                fetched = self.catalog_crawler.fetch_manifest(
                    catalog_url,
                    allow_loopback_for_tests=True,
                    tracker=tracker,
                )
            self.assertEqual(tracker.last(merchant_pk), 1)

            with e2e.start_discovery_indexer(
                self.indexer_node,
                admin_token=token,
                trusted_sellers={merchant_pk},
            ) as (base_url, _):
                status, announce = e2e.http_json_request(f"{base_url}/api/v1/announce")
                self.assertEqual(status, 200)
                self.assertEqual(announce["paid_ad_slots"], 0)

                status, ingest = e2e.http_json_request(
                    f"{base_url}/api/v1/ingest",
                    method="POST",
                    body={"manifest": fetched},
                    headers={"Authorization": f"Bearer {token}"},
                )
                self.assertEqual(status, 200)
                self.assertEqual(ingest["manifests"], 1)

                lock_gtin = offers[0]["gtin14"]
                expected_shard = self.catalog_crawler.gtin_shard_bucket(lock_gtin)
                status, queried = e2e.http_json_request(
                    f"{base_url}/api/v1/query",
                    method="POST",
                    body={"gtin14": lock_gtin, "zip3": "941"},
                )
                self.assertEqual(status, 200)
                self.assertEqual(queried["count"], 1)
                self.assertEqual(queried["results"][0]["listing_id"], "LOCK-TI-01")
                self.assertEqual(queried["results"][0]["shard"], expected_shard)

    def test_3pl_hub_blind_shipping_custody_and_returns(self) -> None:
        """3PL hub enforces blind-shipping PII hygiene, SLA badge award/revocation, custody digest, and HMAC returns."""
        hub_pk = self.pubkeys["hub"]
        token = secrets.token_hex(16)
        mac_key = secrets.token_bytes(32)

        with tempfile.TemporaryDirectory(prefix="mc_e2e_hub_") as tmpdir:
            state_path = Path(tmpdir) / "hub.json"
            with e2e.start_3pl_hub(
                self.hub_node,
                state_path,
                admin_token=token,
                receipt_mac_key=mac_key,
            ) as (hub_base, _, hub_state):
                auth = {"X-Hub-Admin-Token": token}
                st, _ = e2e.http_json_request(
                    f"{hub_base}/register",
                    method="POST",
                    body={
                        "operator_pubkey": hub_pk,
                        "sla_bond_ref": "omni:bond:hub-941",
                        "origin_zip3": "941",
                        "zone_prefixes": ["941", "940"],
                        "daily_cutoff": "14:00",
                    },
                    headers=auth,
                )
                self.assertEqual(st, 200)

                st, stock = e2e.http_json_request(
                    f"{hub_base}/stock",
                    method="POST",
                    body={
                        "sku": "LOCK-TI-01",
                        "qty_delta": 5,
                        "unit_weight_g": 1150,
                        "warehouse_inspected": True,
                        "at": "2027-01-02T08:00:00Z",
                    },
                    headers=auth,
                )
                self.assertEqual(st, 200)
                self.assertEqual(stock["qty"], 5)

                # Blind-ship 2 orders (-2); verify zero buyer PII keys exist in hub state.
                st, stock = e2e.http_json_request(
                    f"{hub_base}/stock",
                    method="POST",
                    body={
                        "sku": "LOCK-TI-01",
                        "qty_delta": -2,
                        "unit_weight_g": 1150,
                        "warehouse_inspected": True,
                        "at": "2027-01-02T10:00:00Z",
                    },
                    headers=auth,
                )
                self.assertEqual(st, 200)
                self.assertEqual(stock["qty"], 3)
                e2e.assert_no_buyer_pii(hub_state.data)

                # On-time dispatch awards badge; late dispatch auto-revokes below 9700 bps.
                st, sla1 = e2e.http_json_request(
                    f"{hub_base}/dispatch",
                    method="POST",
                    body={"dispatched_at": "13:45", "at": "2027-01-02T13:45:00Z"},
                    headers=auth,
                )
                self.assertEqual(st, 200)
                self.assertEqual(sla1["badge"], self.hub_node.BADGE_NAME)

                digest_before_late = self.hub_node.state_digest(hub_state)
                st, sla2 = e2e.http_json_request(
                    f"{hub_base}/dispatch",
                    method="POST",
                    body={"dispatched_at": "16:30", "at": "2027-01-02T16:30:00Z"},
                    headers=auth,
                )
                self.assertEqual(st, 200)
                self.assertIsNone(sla2["badge"])
                self.assertEqual(sla2["on_time_bps"], 5000)
                self.assertNotEqual(digest_before_late, self.hub_node.state_digest(hub_state))

                # Valid return within weight tolerance produces HMAC-authenticated receipt.
                st, receipt = e2e.http_json_request(
                    f"{hub_base}/returns",
                    method="POST",
                    body={
                        "sku": "LOCK-TI-01",
                        "serial": "SN-941-01",
                        "expected_weight_g": 1150,
                        "actual_weight_g": 1155,
                        "refund_amount_cents": 6995,
                        "received_at": "2027-01-02T17:00:00Z",
                    },
                    headers=auth,
                )
                self.assertEqual(st, 200)
                self.assertTrue(receipt["refund_authorized"])
                self.assertTrue(self.return_intake.verify_return_receipt(receipt, mac_key))

    def test_classifieds_multi_indexer_merge_composite_key_and_tombstones(self) -> None:
        """classifieds_engine.mjs merges multi-indexer feeds with (sellerPubkey, listingId) keying."""
        now_unix = int(time.time())
        res = e2e.run_node_classifieds(
            """
            const privA = eng.hexToBytes(input.privA);
            const privB = eng.hexToBytes(input.privB);
            const pubA = eng.privToPubHex(privA);
            const pubB = eng.privToPubHex(privB);
            const photoHash = eng.sha256Hex("bike-photo");

            const aRev1 = eng.signListing({
              listingId: "SHARED-ID-1",
              title: "Seller A Lock v1",
              category: "bikes",
              priceAtomic: "6995",
              zip3: "902",
              geohash: "9q5c",
              delivery: "pickup",
              revision: 1,
              expiresAt: input.now + 3600,
              photoHash,
              sellerPubkey: pubA,
              trustedCircle: false,
            }, privA);
            const aRev2 = eng.signListing({
              ...aRev1,
              title: "Seller A Lock v2",
              priceAtomic: "6500",
              revision: 2,
            }, privA);
            const bRev1 = eng.signListing({
              listingId: "SHARED-ID-1",
              title: "Seller B Lock v1",
              category: "bikes",
              priceAtomic: "7100",
              zip3: "902",
              geohash: "9q5c",
              delivery: "shipped",
              revision: 1,
              expiresAt: input.now + 3600,
              photoHash,
              sellerPubkey: pubB,
              trustedCircle: false,
            }, privB);

            const merged = eng.mergeIndexerResults([
              { indexerId: "idx-1", listings: [aRev1, bRev1], tombstones: [] },
              { indexerId: "idx-2", listings: [aRev2], tombstones: [] },
            ], { now: input.now });

            return {
              count: merged.listings.length,
              bySeller: Object.fromEntries(merged.listings.map((l) => [l.sellerPubkey, { rev: l.revision, price: l.priceAtomic }])),
              duplicatesRemoved: merged.duplicatesRemoved,
              quarantined: merged.quarantined,
              pubA,
              pubB,
            };
            """,
            {
                "privA": e2e.DEMO_MERCHANT_PRIV_HEX,
                "privB": e2e.DEMO_PEER_SELLER_PRIV_HEX,
                "now": now_unix,
            },
        )
        self.assertEqual(res["count"], 2)
        self.assertEqual(res["duplicatesRemoved"], 1)
        self.assertEqual(res["quarantined"], [])
        self.assertEqual(res["bySeller"][res["pubA"]], {"rev": 2, "price": "6500"})
        self.assertEqual(res["bySeller"][res["pubB"]], {"rev": 1, "price": "7100"})

    # ------------------------------------------------------------------
    # Adversarial negative tests
    # ------------------------------------------------------------------

    def test_adversarial_tampered_catalog_merkle_mismatch_and_rollback(self) -> None:
        """Tampered catalog item breaks RFC 9162 Merkle root and rolls back IndexerState atomically."""
        merchant_pk = self.pubkeys["merchant"]
        with tempfile.TemporaryDirectory(prefix="mc_e2e_tamper_") as tmpdir:
            csv_path = Path(tmpdir) / "catalog.csv"
            csv_path.write_text(e2e.SAMPLE_SHOPIFY_CSV, encoding="utf-8")
            offers = self.merchant_bridge.convert(csv_path, "shopify", zip3="902")["offers"]["offers"]
            manifest = e2e.build_well_known_manifest(
                self.catalog_crawler,
                offers=offers,
                merchant_pubkey=merchant_pk,
                zip3="902",
                revision=1,
            )

        tampered = copy.deepcopy(manifest)
        tampered["items"][0]["price_atomic"] = 1  # Price tamper without updating Merkle root.
        tampered_bytes = json.dumps(tampered, allow_nan=False).encode("utf-8")

        with e2e.start_merchant_catalog_server(tampered_bytes) as (catalog_url, _):
            with self.assertRaisesRegex(self.catalog_crawler.ManifestError, "merkle root mismatch"):
                self.catalog_crawler.fetch_manifest(catalog_url, allow_loopback_for_tests=True)

        state = self.indexer_node.IndexerState(trusted_sellers={merchant_pk})
        with self.assertRaisesRegex(self.catalog_crawler.ManifestError, "merkle root mismatch"):
            state.ingest_manifest(tampered)
        # Atomic rollback: no listings or manifest revision persisted.
        self.assertEqual(len(state.listings), 0)
        self.assertEqual(len(state.manifest_revisions), 0)

    def test_adversarial_tampered_signature_and_forged_tombstone_quarantined(self) -> None:
        """Tampered listing price/title and forged tombstone signature quarantine the rogue indexer."""
        now_unix = int(time.time())
        res = e2e.run_node_classifieds(
            """
            const merchantPriv = eng.hexToBytes(input.merchantPriv);
            const attackerPriv = eng.hexToBytes(input.attackerPriv);
            const merchantPub = eng.privToPubHex(merchantPriv);
            const photoHash = eng.sha256Hex("item-photo");

            const validListing = eng.signListing({
              listingId: "LOCK-TI-01",
              title: "Titanium Bike Lock",
              category: "bikes",
              priceAtomic: "6995",
              zip3: "902",
              geohash: "9q5c",
              delivery: "pickup",
              revision: 1,
              expiresAt: input.now + 3600,
              photoHash,
              sellerPubkey: merchantPub,
              trustedCircle: false,
            }, merchantPriv);

            // Tamper price after signing.
            const tamperedListing = { ...validListing, priceAtomic: "1" };

            // Attacker signs a tombstone claiming merchantPub as sellerPubkey.
            const forgedTombstone = eng.signTombstone({
              listingId: "LOCK-TI-01",
              kind: "SoldOut",
              revision: 2,
              sellerPubkey: merchantPub,
            }, attackerPriv);

            const merged = eng.mergeIndexerResults([
              { indexerId: "honest-idx", listings: [validListing], tombstones: [] },
              { indexerId: "rogue-idx", listings: [tamperedListing], tombstones: [forgedTombstone] },
            ], { now: input.now });

            return {
              validVerified: eng.verifyListing(validListing),
              tamperedVerified: eng.verifyListing(tamperedListing),
              forgedTombVerified: eng.verifyTombstone(forgedTombstone),
              mergedCount: merged.listings.length,
              mergedPrice: merged.listings[0]?.priceAtomic,
              quarantined: merged.quarantined,
            };
            """,
            {
                "merchantPriv": e2e.DEMO_MERCHANT_PRIV_HEX,
                "attackerPriv": e2e.DEMO_PEER_SELLER_PRIV_HEX,
                "now": now_unix,
            },
        )
        self.assertTrue(res["validVerified"])
        self.assertFalse(res["tamperedVerified"])
        self.assertFalse(res["forgedTombVerified"])
        self.assertEqual(res["mergedCount"], 1)
        self.assertEqual(res["mergedPrice"], "6995")
        self.assertEqual(len(res["quarantined"]), 1)
        self.assertEqual(res["quarantined"][0]["indexerId"], "rogue-idx")
        self.assertIn("forged-tombstone", res["quarantined"][0]["reasons"])
        self.assertIn("forged-signature-or-tampered-price", res["quarantined"][0]["reasons"])

    def test_adversarial_ssrf_redirects_origin_hijack_and_csrf(self) -> None:
        """SSRF targets, HTTP redirects, cross-origin manifest/hijack, and CSRF POSTs are all rejected."""
        ssrf_urls = [
            "http://127.0.0.1/.well-known/mastercoin-catalog.json",
            "https://169.254.169.254/.well-known/mastercoin-catalog.json",
            "https://10.0.0.1/.well-known/mastercoin-catalog.json",
            "http://shop.example/.well-known/mastercoin-catalog.json",
            "https://user:pass@shop.example/.well-known/mastercoin-catalog.json",
            "https://shop.example/.well-known/mastercoin-catalog/../secret.json",
            "https://shop.local/.well-known/mastercoin-catalog.json",
        ]
        for bad_url in ssrf_urls:
            with self.subTest(url=bad_url):
                with self.assertRaises(self.catalog_crawler.SsrfError):
                    self.catalog_crawler.validate_url(bad_url)

        # Redirects are strictly disabled in fetch_manifest.
        with e2e.start_merchant_catalog_server(b"{}", redirect_to="https://evil.example/.well-known/mastercoin-catalog.json") as (
            redir_url,
            _,
        ):
            with self.assertRaisesRegex(self.catalog_crawler.SsrfError, "redirects disabled"):
                self.catalog_crawler.fetch_manifest(redir_url, allow_loopback_for_tests=True)

        # Cross-origin catalog_url vs source_url mismatch and cross-merchant origin hijack.
        merchant_pk = self.pubkeys["merchant"]
        peer_pk = self.pubkeys["peer_seller"]
        item_m = [{"listing_id": "A1", "seller": merchant_pk, "price_atomic": 100, "revision": 1}]
        manifest_mismatch = {
            "version": 1,
            "merchant_pubkey": merchant_pk,
            "revision": 1,
            "item_count": 1,
            "published_at_unix": 1_700_000_000,
            "expires_at_unix": 1_700_086_400,
            "merkle_root": self.catalog_crawler.compute_merkle_root(item_m),
            "catalog_url": "https://other.example/.well-known/mastercoin-catalog.json",
            "items": item_m,
        }
        with self.assertRaisesRegex(self.catalog_crawler.ManifestError, "origin does not match"):
            self.catalog_crawler.validate_manifest(
                manifest_mismatch,
                source_url="https://merchant.example/.well-known/mastercoin-catalog.json",
            )

        tracker = self.catalog_crawler.RevisionTracker()
        origin_url = "https://merchant.example/.well-known/mastercoin-catalog.json"
        tracker.check_and_record(merchant_pk, 1, origin=origin_url)
        with self.assertRaisesRegex(self.catalog_crawler.ManifestError, "already bound to another merchant_pubkey"):
            tracker.check_and_record(peer_pk, 1, origin=origin_url)

        # Cross-origin CSRF rejected by both DiscoveryIndexerServer and HubHTTPServer.
        token = secrets.token_hex(16)
        with e2e.start_discovery_indexer(
            self.indexer_node,
            admin_token=token,
            trusted_sellers={merchant_pk},
        ) as (idx_base, _):
            st, _ = e2e.http_json_request(
                f"{idx_base}/api/v1/query",
                method="POST",
                body={"zip3": "902"},
                headers={"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"},
            )
            self.assertEqual(st, 403)

        with tempfile.TemporaryDirectory(prefix="mc_e2e_csrf_") as tmpdir:
            with e2e.start_3pl_hub(
                self.hub_node,
                Path(tmpdir) / "hub.json",
                admin_token=token,
                receipt_mac_key=secrets.token_bytes(32),
            ) as (hub_base, _, _):
                st, _ = e2e.http_json_request(
                    f"{hub_base}/dispatch",
                    method="POST",
                    body={"dispatched_at": "12:00"},
                    headers={
                        "Authorization": f"Bearer {token}",
                        "Origin": "https://evil.example",
                        "Sec-Fetch-Site": "cross-site",
                    },
                )
                self.assertEqual(st, 403)

    def test_adversarial_tombstone_resurrection_rejected(self) -> None:
        """Tombstone suppresses resurrection in both DiscoveryIndexer and classifieds_engine.mjs."""
        merchant_pk = self.pubkeys["merchant"]
        peer_pk = self.pubkeys["peer_seller"]
        state = self.indexer_node.IndexerState(trusted_sellers={merchant_pk, peer_pk})

        state.ingest_listing(
            {"listing_id": "ITEM-1", "seller": merchant_pk, "price_atomic": 500, "revision": 1}
        )
        state.ingest_listing(
            {"listing_id": "ITEM-1", "seller": peer_pk, "price_atomic": 600, "revision": 1}
        )
        state.ingest_tombstone(
            {"type": "SoldOut", "seller": merchant_pk, "listing_id": "ITEM-1", "revision": 2}
        )

        # Resurrection at rev <= 2 must fail for merchant_pk, while peer_pk's ITEM-1 remains live.
        with self.assertRaisesRegex(ValueError, "suppressed by tombstone"):
            state.ingest_listing(
                {"listing_id": "ITEM-1", "seller": merchant_pk, "price_atomic": 500, "revision": 2}
            )
        q = state.query({})
        self.assertEqual(len(q["results"]), 1)
        self.assertEqual(q["results"][0]["seller"], peer_pk)

        # In classifieds_engine.mjs, tombstones are irrevocable even against higher revisions (rev 5 > rev 2).
        now_unix = int(time.time())
        res = e2e.run_node_classifieds(
            """
            const priv = eng.hexToBytes(input.priv);
            const pub = eng.privToPubHex(priv);
            const photoHash = eng.sha256Hex("photo");
            const tomb = eng.signTombstone({
              listingId: "ITEM-1",
              kind: "SoldOut",
              revision: 2,
              sellerPubkey: pub,
            }, priv);
            const stale = eng.signListing({
              listingId: "ITEM-1",
              title: "Stale Copy",
              category: "electronics",
              priceAtomic: "500",
              zip3: "902",
              geohash: "9q5c",
              delivery: "pickup",
              revision: 1,
              expiresAt: input.now + 3600,
              photoHash,
              sellerPubkey: pub,
              trustedCircle: false,
            }, priv);
            const zombie = eng.signListing({
              ...stale,
              title: "Zombie Higher Revision",
              revision: 5,
            }, priv);
            const merged = eng.mergeIndexerResults([
              { indexerId: "tomb-idx", listings: [], tombstones: [tomb] },
              { indexerId: "stale-idx", listings: [stale], tombstones: [] },
              { indexerId: "zombie-idx", listings: [zombie], tombstones: [] },
            ], { now: input.now });
            return {
              listings: merged.listings,
              quarantined: merged.quarantined,
            };
            """,
            {"priv": e2e.DEMO_MERCHANT_PRIV_HEX, "now": now_unix},
        )
        self.assertEqual(res["listings"], [])
        q_map = {q["indexerId"]: q["reasons"] for q in res["quarantined"]}
        self.assertIn("censored-tombstone-stale-listing", q_map["stale-idx"])
        self.assertIn("irrevocable-tombstone-resurrection", q_map["zombie-idx"])

    def test_adversarial_invalid_and_injected_draft_pay_uris(self) -> None:
        """Malformed, tampered, or parameter-injected mastercoin-draft://pay? URIs are rejected."""
        valid_uri = self.merchant_bridge.build_draft_pay_uri(
            sku="LOCK-TI-01",
            gtin14="00012345678905",
            amount_atomic=6995,
        )
        self.assertTrue(self.merchant_bridge.verify_draft_pay_uri(valid_uri))

        bad_uris = [
            valid_uri.replace("amt=6995", "amt=1"),  # tampered amount (checksum mismatch)
            valid_uri[:-1] + ("0" if valid_uri[-1] != "0" else "1"),  # bad checksum
            valid_uri.replace("mastercoin-draft://pay?", "mastercoin://pay?"),  # wrong scheme
            valid_uri + "&amt=1",  # duplicate/injected parameter
            valid_uri + "#frag",  # fragment injection
            valid_uri.replace("&net=mainnet", "&net=mainnet?extra=1"),  # extra '?'
            valid_uri.replace("&cs=", "&sig=deadbeef&cs="),  # sig forbidden in unsigned draft
            valid_uri + "\n",  # control character
            valid_uri + "é",  # non-ASCII
            "mastercoin-draft://pay?asset=USD&pk=" + ("0" * 66) + "&amt=1&net=mainnet&rails=omni&exp=1&cs=00000000",
        ]
        for bad in bad_uris:
            with self.subTest(uri=bad[:80]):
                self.assertFalse(self.merchant_bridge.verify_draft_pay_uri(bad))

        # Builder rejects control-character SKU, invalid GTIN check digit, bool/zero amount, bad net.
        with self.assertRaises(ValueError):
            self.merchant_bridge.build_draft_pay_uri(sku="BAD\x00SKU", gtin14="00012345678905", amount_atomic=100)
        with self.assertRaises(ValueError):
            self.merchant_bridge.build_draft_pay_uri(sku="OK-1", gtin14="00012345678900", amount_atomic=100)
        with self.assertRaises(ValueError):
            self.merchant_bridge.build_draft_pay_uri(sku="OK-1", gtin14="00012345678905", amount_atomic=True)
        with self.assertRaises(ValueError):
            self.merchant_bridge.build_draft_pay_uri(sku="OK-1", gtin14="00012345678905", amount_atomic=0)
        with self.assertRaises(ValueError):
            self.merchant_bridge.build_draft_pay_uri(sku="OK-1", gtin14="00012345678905", amount_atomic=100, net="evilnet")

    def test_adversarial_unauthorized_3pl_state_transitions(self) -> None:
        """Unauthorized HTTP calls, invalid state transitions, weight fraud, and tampered receipts fail closed."""
        hub_pk = self.pubkeys["hub"]
        other_pk = self.pubkeys["peer_seller"]
        token = secrets.token_hex(16)
        mac_key = secrets.token_bytes(32)

        with tempfile.TemporaryDirectory(prefix="mc_e2e_3pl_adv_") as tmpdir:
            state_path = Path(tmpdir) / "hub.json"
            with e2e.start_3pl_hub(
                self.hub_node,
                state_path,
                admin_token=token,
                receipt_mac_key=mac_key,
            ) as (hub_base, _, _):
                good_auth = {"Authorization": f"Bearer {token}"}
                bad_auth = {"Authorization": "Bearer wrong-token"}

                # 1. Unauthenticated / wrong-token mutations rejected with 401.
                for path, payload in [
                    ("/register", {"operator_pubkey": hub_pk, "sla_bond_ref": "b", "origin_zip3": "902", "zone_prefixes": ["902"], "daily_cutoff": "14:00"}),
                    ("/stock", {"sku": "SKU-001", "qty_delta": 1, "unit_weight_g": 100}),
                    ("/dispatch", {"dispatched_at": "12:00"}),
                    ("/returns", {"sku": "SKU-001", "serial": "SN-001", "expected_weight_g": 100, "actual_weight_g": 100, "refund_amount_cents": 100}),
                ]:
                    st_no_auth, _ = e2e.http_json_request(f"{hub_base}{path}", method="POST", body=payload)
                    self.assertEqual(st_no_auth, 401)
                    st_bad_auth, _ = e2e.http_json_request(f"{hub_base}{path}", method="POST", body=payload, headers=bad_auth)
                    self.assertEqual(st_bad_auth, 401)

                # 2. Stock / dispatch before hub registration rejected with 400.
                st, err = e2e.http_json_request(
                    f"{hub_base}/stock",
                    method="POST",
                    body={"sku": "SKU-001", "qty_delta": 5, "unit_weight_g": 500},
                    headers=good_auth,
                )
                self.assertEqual(st, 400)
                self.assertIn("not registered", err["error"])

                st, _ = e2e.http_json_request(
                    f"{hub_base}/dispatch",
                    method="POST",
                    body={"dispatched_at": "12:00"},
                    headers=good_auth,
                )
                self.assertEqual(st, 400)

                # Register hub legitimately.
                st, _ = e2e.http_json_request(
                    f"{hub_base}/register",
                    method="POST",
                    body={
                        "operator_pubkey": hub_pk,
                        "sla_bond_ref": "omni:bond:hub-1",
                        "origin_zip3": "902",
                        "zone_prefixes": ["902"],
                        "daily_cutoff": "14:00",
                    },
                    headers=good_auth,
                )
                self.assertEqual(st, 200)

                # 3. Hijacking hub registration to a different operator_pubkey rejected with 400.
                st, err = e2e.http_json_request(
                    f"{hub_base}/register",
                    method="POST",
                    body={
                        "operator_pubkey": other_pk,
                        "sla_bond_ref": "omni:bond:hijack",
                        "origin_zip3": "902",
                        "zone_prefixes": ["902"],
                        "daily_cutoff": "14:00",
                    },
                    headers=good_auth,
                )
                self.assertEqual(st, 400)
                self.assertIn("different operator_pubkey", err["error"])

                # 4. Stock depletion below zero rejected with 400.
                st, err = e2e.http_json_request(
                    f"{hub_base}/stock",
                    method="POST",
                    body={"sku": "SKU-001", "qty_delta": -1, "unit_weight_g": 500},
                    headers=good_auth,
                )
                self.assertEqual(st, 400)
                self.assertIn("below zero", err["error"])

                # 5. Brick-in-box weight mismatch return is denied refund & tamper breaks MAC.
                st, bad_weight_receipt = e2e.http_json_request(
                    f"{hub_base}/returns",
                    method="POST",
                    body={
                        "sku": "SKU-001",
                        "serial": "SN-FRAUD-1",
                        "expected_weight_g": 1000,
                        "actual_weight_g": 200,
                        "refund_amount_cents": 5000,
                        "received_at": "2027-01-02T15:00:00Z",
                    },
                    headers=good_auth,
                )
                self.assertEqual(st, 200)
                self.assertEqual(bad_weight_receipt["status"], "rejected_weight_mismatch")
                self.assertFalse(bad_weight_receipt["refund_authorized"])
                self.assertTrue(self.return_intake.verify_return_receipt(bad_weight_receipt, mac_key))

                # Tampering refund_authorized -> True breaks HMAC verification.
                tampered_receipt = copy.deepcopy(bad_weight_receipt)
                tampered_receipt["refund_authorized"] = True
                self.assertFalse(self.return_intake.verify_return_receipt(tampered_receipt, mac_key))

                # 6. Duplicate return replay for same (sku, serial) rejected with 400.
                st, err = e2e.http_json_request(
                    f"{hub_base}/returns",
                    method="POST",
                    body={
                        "sku": "SKU-001",
                        "serial": "SN-FRAUD-1",
                        "expected_weight_g": 1000,
                        "actual_weight_g": 1000,
                        "refund_amount_cents": 5000,
                        "received_at": "2027-01-02T15:05:00Z",
                    },
                    headers=good_auth,
                )
                self.assertEqual(st, 400)
                self.assertIn("duplicate return", err["error"])


if __name__ == "__main__":
    unittest.main()
