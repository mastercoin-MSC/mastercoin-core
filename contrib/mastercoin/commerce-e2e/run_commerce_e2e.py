#!/usr/bin/env python3
"""Unified End-to-End Commerce Integration Harness & Local Demo Runner.

Zero external dependencies: 100% Python 3 standard library + Node.js 22 built-ins.

Exercises all merged Wave 1-5 Mastercoin Commerce components together:
  1. contrib/mastercoin/merchant-bridge/     (CSV -> offers, POS feed, draft URIs)
  2. contrib/mastercoin/discovery-indexer/   (.well-known crawler + HTTP indexer + tombstones)
  3. contrib/mastercoin/3pl-hub-kit/         (3PL blind shipping, SLA badge, custody proof, returns)
  4. web/mastercoin-classifieds/             (Node.js multi-indexer merge + tombstone suppression)
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import http.server
import importlib.util
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from types import ModuleType

REPO_ROOT = Path(__file__).resolve().parents[3]
MERCHANT_BRIDGE_DIR = REPO_ROOT / "contrib" / "mastercoin" / "merchant-bridge"
DISCOVERY_INDEXER_DIR = REPO_ROOT / "contrib" / "mastercoin" / "discovery-indexer"
HUB_KIT_DIR = REPO_ROOT / "contrib" / "mastercoin" / "3pl-hub-kit"
CLASSIFIEDS_ENGINE_PATH = REPO_ROOT / "web" / "mastercoin-classifieds" / "classifieds_engine.mjs"

# Deterministic throwaway 32-byte test private keys (never used with real funds).
DEMO_MERCHANT_PRIV_HEX = "0000000000000000000000000000000000000000000000000000000000000001"
DEMO_PEER_SELLER_PRIV_HEX = "0000000000000000000000000000000000000000000000000000000000000002"
DEMO_HUB_PRIV_HEX = "0000000000000000000000000000000000000000000000000000000000000003"

SAMPLE_SHOPIFY_CSV = """\
Handle,Title,Body (HTML),Variant SKU,Variant Barcode,Variant Price,Variant Inventory Qty,Status,Type
titanium-lock,Titanium Bike Lock,<p>Hardened U-lock for city commuting</p>,LOCK-TI-01,012345678905,69.95,12,active,bikes
usb-c-hub,USB-C 8-Port Dock,<p>Aluminum gigabit dock</p>,DOCK-USBC-02,036000291452,44.50,8,active,electronics
sold-out-lamp,Vintage Desk Lamp,<p>Last unit cleared</p>,LAMP-03,042100005264,29.00,0,active,furniture
"""


def _load_module(name: str, file_path: Path, extra_sys_path: Path | None = None) -> ModuleType:
    """Dynamically load a sibling Python module without mutating sibling directories."""
    if extra_sys_path is not None:
        p = str(extra_sys_path)
        if p not in sys.path:
            sys.path.insert(0, p)
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, str(file_path))
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load module {name} from {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def load_components() -> dict[str, ModuleType]:
    """Load the Python commerce component modules from contrib/mastercoin/."""
    merchant_bridge = _load_module(
        "merchant_bridge",
        MERCHANT_BRIDGE_DIR / "merchant_bridge.py",
    )
    catalog_crawler = _load_module(
        "catalog_crawler",
        DISCOVERY_INDEXER_DIR / "catalog_crawler.py",
        extra_sys_path=DISCOVERY_INDEXER_DIR,
    )
    indexer_node = _load_module(
        "indexer_node",
        DISCOVERY_INDEXER_DIR / "indexer_node.py",
        extra_sys_path=DISCOVERY_INDEXER_DIR,
    )
    hub_node = _load_module(
        "hub_node",
        HUB_KIT_DIR / "hub_node.py",
        extra_sys_path=HUB_KIT_DIR,
    )
    return_intake = _load_module(
        "return_intake",
        HUB_KIT_DIR / "return_intake.py",
        extra_sys_path=HUB_KIT_DIR,
    )
    return {
        "merchant_bridge": merchant_bridge,
        "catalog_crawler": catalog_crawler,
        "indexer_node": indexer_node,
        "hub_node": hub_node,
        "return_intake": return_intake,
    }


def run_node_classifieds(js_body: str, payload: dict) -> dict:
    """Execute a small ESM snippet against web/mastercoin-classifieds/classifieds_engine.mjs."""
    node_bin = shutil.which("node")
    if not node_bin:
        raise RuntimeError("node binary not found on PATH (Node.js 22+ required)")
    engine_url = CLASSIFIEDS_ENGINE_PATH.resolve().as_uri()
    script = (
        f'import * as eng from {json.dumps(engine_url)};\n'
        'import fs from "node:fs";\n'
        'const input = JSON.parse(fs.readFileSync(0, "utf8"));\n'
        'const result = await (async (eng, input) => {\n'
        f"{js_body}\n"
        "})(eng, input);\n"
        'process.stdout.write(JSON.stringify(result));\n'
    )
    proc = subprocess.run(
        [node_bin, "--input-type=module", "-e", script],
        input=json.dumps(payload).encode("utf-8"),
        capture_output=True,
        timeout=30,
        check=False,
    )
    if proc.returncode != 0:
        stderr = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"node classifieds invocation failed (rc={proc.returncode}): {stderr}")
    return json.loads(proc.stdout.decode("utf-8"))


def derive_demo_pubkeys() -> dict[str, str]:
    """Derive valid 33-byte compressed secp256k1 pubkeys via classifieds_engine.mjs."""
    return run_node_classifieds(
        """
        const out = {};
        for (const [k, privHex] of Object.entries(input)) {
          out[k] = eng.privToPubHex(eng.hexToBytes(privHex));
        }
        return out;
        """,
        {
            "merchant": DEMO_MERCHANT_PRIV_HEX,
            "peer_seller": DEMO_PEER_SELLER_PRIV_HEX,
            "hub": DEMO_HUB_PRIV_HEX,
        },
    )


def http_json_request(
    url: str,
    *,
    method: str = "GET",
    body: dict | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
) -> tuple[int, dict]:
    """Issue a loopback HTTP JSON request with no proxy and guaranteed socket cleanup."""
    req_headers = {"Accept": "application/json"}
    data = None
    if body is not None:
        data = json.dumps(body, allow_nan=False).encode("utf-8")
        req_headers["Content-Type"] = "application/json"
        req_headers["Content-Length"] = str(len(data))
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read()
            return resp.status, json.loads(raw.decode("utf-8"))
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read()
            parsed = json.loads(raw.decode("utf-8")) if raw else {"error": str(exc.reason)}
            return exc.code, parsed
        finally:
            exc.close()


@contextlib.contextmanager
def start_merchant_catalog_server(manifest_bytes: bytes, *, redirect_to: str | None = None):
    """Serve /.well-known/mastercoin-catalog.json on a loopback ephemeral port."""
    class _CatalogHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if redirect_to is not None:
                self.send_response(302)
                self.send_header("Location", redirect_to)
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()
                return
            if self.path == "/.well-known/mastercoin-catalog.json":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(manifest_bytes)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(manifest_bytes)
            else:
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()

    class _Server(http.server.ThreadingHTTPServer):
        daemon_threads = True
        allow_reuse_address = True

    srv = _Server(("127.0.0.1", 0), _CatalogHandler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}/.well-known/mastercoin-catalog.json", srv
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=5.0)


@contextlib.contextmanager
def start_discovery_indexer(
    indexer_node: ModuleType,
    *,
    admin_token: str,
    trusted_sellers: set[str],
):
    """Start DiscoveryIndexerServer on 127.0.0.1:0 with clean shutdown."""
    srv = indexer_node.DiscoveryIndexerServer(
        ("127.0.0.1", 0),
        admin_token=admin_token,
        trusted_sellers=trusted_sellers,
    )
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}", srv
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=5.0)


@contextlib.contextmanager
def start_3pl_hub(
    hub_node: ModuleType,
    state_path: Path,
    *,
    admin_token: str,
    receipt_mac_key: bytes,
):
    """Start HubHTTPServer on 127.0.0.1:0 with clean shutdown."""
    state = hub_node.HubState(str(state_path))
    srv = hub_node.HubHTTPServer(
        ("127.0.0.1", 0),
        hub_node.make_handler(state),
        state=state,
        admin_token=admin_token,
        receipt_mac_key=receipt_mac_key,
    )
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}", srv, state
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=5.0)


_PII_TOKENS = ("address", "street", "city", "state", "zip", "zipcode", "postal", "location", "phone", "email")
_ALLOWED_ZIP3_KEYS = frozenset({"zip3", "origin_zip3"})


def assert_no_buyer_pii(obj) -> None:
    """Raise ValueError if a structure contains street-address or contact PII keys."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            lk = str(k).lower()
            if lk not in _ALLOWED_ZIP3_KEYS and any(tok in lk for tok in _PII_TOKENS):
                raise ValueError(f"PII-like key present in blind-shipping state: {k!r}")
            assert_no_buyer_pii(v)
    elif isinstance(obj, list):
        for v in obj:
            assert_no_buyer_pii(v)


def build_well_known_manifest(
    catalog_crawler: ModuleType,
    *,
    offers: list[dict],
    merchant_pubkey: str,
    zip3: str,
    geohash: str = "9q5c",
    revision: int = 1,
    now_unix: int | None = None,
    catalog_url: str | None = None,
) -> dict:
    """Convert merchant-bridge offers into a canonical .well-known/mastercoin-catalog.json manifest."""
    ts = int(time.time()) if now_unix is None else int(now_unix)
    items = []
    for offer in offers:
        if offer.get("availability") != "in_stock":
            continue
        items.append(
            {
                "listing_id": offer["sku"],
                "seller": merchant_pubkey,
                "title": offer["title"],
                "category": offer["category"],
                "gtin14": offer["gtin14"],
                "price_atomic": offer["price_atomic"],
                "zip3": zip3,
                "geohash": geohash,
                "revision": revision,
                "pay_uri": offer["pay_uri"],
            }
        )
    merkle_root = catalog_crawler.compute_merkle_root(items)
    manifest = {
        "version": 1,
        "name": "Demo Merchant Commerce Catalog",
        "merchant_pubkey": merchant_pubkey,
        "revision": revision,
        "item_count": len(items),
        "published_at_unix": ts,
        "expires_at_unix": ts + 86_400,
        "merkle_root": merkle_root,
        "items": items,
    }
    if catalog_url is not None:
        manifest["catalog_url"] = catalog_url
    return manifest


def run_e2e(*, zip3: str = "902", verbose: bool = False) -> dict:
    """Run the complete Wave 1-5 Mastercoin Commerce E2E pipeline and return a structured summary."""
    mods = load_components()
    merchant_bridge = mods["merchant_bridge"]
    catalog_crawler = mods["catalog_crawler"]
    indexer_node = mods["indexer_node"]
    hub_node = mods["hub_node"]
    return_intake = mods["return_intake"]

    pubkeys = derive_demo_pubkeys()
    merchant_pk = pubkeys["merchant"]
    peer_seller_pk = pubkeys["peer_seller"]
    hub_pk = pubkeys["hub"]

    now_unix = int(time.time())
    indexer_token = secrets.token_hex(16)
    hub_token = secrets.token_hex(16)
    receipt_mac_key = secrets.token_bytes(32)

    with tempfile.TemporaryDirectory(prefix="mastercoin_commerce_e2e_") as tmpdir:
        tmp = Path(tmpdir)
        csv_path = tmp / "shopify_export.csv"
        csv_path.write_text(SAMPLE_SHOPIFY_CSV, encoding="utf-8")

        # ------------------------------------------------------------------
        # Stage 1: Merchant Bridge -> offers, POS feed, draft URIs, manifest
        # ------------------------------------------------------------------
        bridge_out = merchant_bridge.convert(
            csv_path,
            "shopify",
            zip3=zip3,
            same_day_cutoff_hour=14,
            seller="demo-bike-tech",
        )
        offers = bridge_out["offers"]["offers"]
        if bridge_out["validation_report"]["rejected"] != 0:
            raise AssertionError(f"unexpected rejected rows: {bridge_out['validation_report']}")
        if len(offers) != 3:
            raise AssertionError(f"expected 3 offers, got {len(offers)}")

        for offer in offers:
            if not merchant_bridge.verify_draft_pay_uri(offer["pay_uri"]):
                raise AssertionError(f"draft pay_uri failed verification: {offer['pay_uri']}")
        merchant_bridge.assert_no_pii(bridge_out["pos_feed"])

        manifest = build_well_known_manifest(
            catalog_crawler,
            offers=offers,
            merchant_pubkey=merchant_pk,
            zip3=zip3,
            revision=1,
            now_unix=now_unix,
        )
        manifest_bytes = json.dumps(manifest, allow_nan=False, separators=(",", ":")).encode("utf-8")
        (tmp / "mastercoin-catalog.json").write_bytes(manifest_bytes)

        # ------------------------------------------------------------------
        # Stage 2: Loopback Merchant HTTP Server -> Crawler -> Discovery Indexer
        # ------------------------------------------------------------------
        tracker = catalog_crawler.RevisionTracker()
        with start_merchant_catalog_server(manifest_bytes) as (catalog_url, _):
            fetched_manifest = catalog_crawler.fetch_manifest(
                catalog_url,
                allow_loopback_for_tests=True,
                tracker=tracker,
            )

        if fetched_manifest["merkle_root"] != manifest["merkle_root"]:
            raise AssertionError("fetched manifest merkle_root mismatch")

        with start_discovery_indexer(
            indexer_node,
            admin_token=indexer_token,
            trusted_sellers={merchant_pk},
        ) as (indexer_base, _):
            auth_hdr = {"Authorization": f"Bearer {indexer_token}"}

            status, announce = http_json_request(f"{indexer_base}/api/v1/announce")
            if status != 200 or announce.get("paid_ad_slots") != 0:
                raise AssertionError(f"unexpected announce response: {status} {announce}")

            status, ingest_resp = http_json_request(
                f"{indexer_base}/api/v1/ingest",
                method="POST",
                body={"manifest": fetched_manifest},
                headers=auth_hdr,
            )
            if status != 200 or ingest_resp.get("manifests") != 1:
                raise AssertionError(f"manifest ingest failed: {status} {ingest_resp}")

            status, query_resp = http_json_request(
                f"{indexer_base}/api/v1/query",
                method="POST",
                body={"zip3": zip3, "max_price_atomic": 10000},
            )
            if status != 200 or query_resp.get("count") != 2:
                raise AssertionError(f"query failed: {status} {query_resp}")

            # Apply a monotonic SoldOut tombstone for DOCK-USBC-02 at revision 2.
            sold_out_tomb = {
                "type": "SoldOut",
                "seller": merchant_pk,
                "listing_id": "DOCK-USBC-02",
                "revision": 2,
            }
            status, tomb_resp = http_json_request(
                f"{indexer_base}/api/v1/ingest",
                method="POST",
                body={"tombstones": [sold_out_tomb]},
                headers=auth_hdr,
            )
            if status != 200 or tomb_resp.get("tombstones") != 1:
                raise AssertionError(f"tombstone ingest failed: {status} {tomb_resp}")

            status, post_tomb_query = http_json_request(
                f"{indexer_base}/api/v1/query",
                method="POST",
                body={"zip3": zip3},
            )
            active_ids = [r["listing_id"] for r in post_tomb_query.get("results", [])]
            if active_ids != ["LOCK-TI-01"]:
                raise AssertionError(f"expected only LOCK-TI-01 after tombstone, got {active_ids}")

            # Attempt tombstone resurrection at revision 2 -> must fail with HTTP 400.
            resurrect_status, _ = http_json_request(
                f"{indexer_base}/api/v1/ingest",
                method="POST",
                body={
                    "listing": {
                        "listing_id": "DOCK-USBC-02",
                        "seller": merchant_pk,
                        "title": "Resurrected Dock",
                        "price_atomic": 4450,
                        "zip3": zip3,
                        "revision": 2,
                    }
                },
                headers=auth_hdr,
            )
            if resurrect_status != 400:
                raise AssertionError(f"expected 400 on tombstone resurrection, got {resurrect_status}")

        # ------------------------------------------------------------------
        # Stage 3: 3PL / Retail Hub Kit (blind shipping, SLA, custody, returns)
        # ------------------------------------------------------------------
        hub_state_path = tmp / "hub_state.json"
        order_sku = "LOCK-TI-01"
        order_serial = "SN-LOCK-0001"
        order_weight_g = 1150
        order_price_cents = 6995
        escrow_txid = hashlib.sha256(b"demo-escrow-tx-lock-ti-01").hexdigest()
        delivery_secret = hashlib.sha256(b"demo-doorstep-delivery-secret-01").hexdigest()

        with start_3pl_hub(
            hub_node,
            hub_state_path,
            admin_token=hub_token,
            receipt_mac_key=receipt_mac_key,
        ) as (hub_base, _, hub_state):
            hub_auth = {"Authorization": f"Bearer {hub_token}"}

            status, hub_reg = http_json_request(
                f"{hub_base}/register",
                method="POST",
                body={
                    "operator_pubkey": hub_pk,
                    "sla_bond_ref": "omni:bond:hub-west-902",
                    "origin_zip3": zip3,
                    "zone_prefixes": [zip3, "900", "904"],
                    "daily_cutoff": "14:00",
                },
                headers=hub_auth,
            )
            if status != 200 or hub_reg.get("origin_zip3") != zip3:
                raise AssertionError(f"hub register failed: {status} {hub_reg}")

            # Attest warehouse-inspected stock for LOCK-TI-01 (+12 units).
            status, stock_in = http_json_request(
                f"{hub_base}/stock",
                method="POST",
                body={
                    "sku": order_sku,
                    "qty_delta": 12,
                    "unit_weight_g": order_weight_g,
                    "warehouse_inspected": True,
                    "at": "2027-01-02T09:00:00Z",
                },
                headers=hub_auth,
            )
            if status != 200 or stock_in.get("qty") != 12:
                raise AssertionError(f"stock attest failed: {status} {stock_in}")

            # Blind-ship 1 unit (-1) — hub only tracks SKU, weight, and ZIP-3 zone (zero buyer PII).
            status, stock_ship = http_json_request(
                f"{hub_base}/stock",
                method="POST",
                body={
                    "sku": order_sku,
                    "qty_delta": -1,
                    "unit_weight_g": order_weight_g,
                    "warehouse_inspected": True,
                    "at": "2027-01-02T11:30:00Z",
                },
                headers=hub_auth,
            )
            if status != 200 or stock_ship.get("qty") != 11:
                raise AssertionError(f"blind-ship stock depletion failed: {status} {stock_ship}")

            # Record on-time dispatch before 14:00 cutoff -> awards MastercoinPrime badge.
            status, sla_after = http_json_request(
                f"{hub_base}/dispatch",
                method="POST",
                body={"dispatched_at": "12:15", "at": "2027-01-02T12:15:00Z"},
                headers=hub_auth,
            )
            if status != 200 or sla_after.get("badge") != hub_node.BADGE_NAME:
                raise AssertionError(f"dispatch SLA failed: {status} {sla_after}")

            # Custody proof digest of hub state (deterministic, PII-free).
            custody_digest = hub_node.state_digest(hub_state)
            assert_no_buyer_pii(hub_state.data)

            # Process an authenticated return drop-off within weight tolerance.
            status, return_receipt = http_json_request(
                f"{hub_base}/returns",
                method="POST",
                body={
                    "sku": order_sku,
                    "serial": order_serial,
                    "expected_weight_g": order_weight_g,
                    "actual_weight_g": order_weight_g + 10,
                    "refund_amount_cents": order_price_cents,
                    "received_at": "2027-01-02T16:00:00Z",
                },
                headers=hub_auth,
            )
            if status != 200 or return_receipt.get("refund_authorized") is not True:
                raise AssertionError(f"return intake failed: {status} {return_receipt}")
            if not return_intake.verify_return_receipt(return_receipt, receipt_mac_key):
                raise AssertionError("return receipt HMAC verification failed")

        # ------------------------------------------------------------------
        # Stage 4: Classifieds Frontend Engine (Node.js multi-indexer merge)
        # ------------------------------------------------------------------
        classifieds_result = run_node_classifieds(
            """
            const merchantPriv = eng.hexToBytes(input.merchantPrivHex);
            const peerPriv = eng.hexToBytes(input.peerPrivHex);
            const merchantPub = eng.privToPubHex(merchantPriv);
            const peerPub = eng.privToPubHex(peerPriv);
            const now = input.nowUnix;
            const photoHash = eng.sha256Hex("demo-product-photo-v1");

            const lockListing = eng.signListing({
              listingId: "LOCK-TI-01",
              title: "Titanium Bike Lock",
              category: "bikes",
              priceAtomic: "6995",
              zip3: input.zip3,
              geohash: "9q5c",
              delivery: "same-day",
              revision: 1,
              expiresAt: now + 86400,
              photoHash,
              sellerPubkey: merchantPub,
              trustedCircle: false,
            }, merchantPriv);

            // Second seller intentionally uses the SAME listingId ("LOCK-TI-01")
            // to prove composite (sellerPubkey, listingId) keying prevents clobbering.
            const peerSameIdListing = eng.signListing({
              listingId: "LOCK-TI-01",
              title: "Peer Seller Titanium Lock",
              category: "bikes",
              priceAtomic: "7200",
              zip3: input.zip3,
              geohash: "9q5c",
              delivery: "pickup",
              revision: 1,
              expiresAt: now + 86400,
              photoHash,
              sellerPubkey: peerPub,
              trustedCircle: false,
            }, peerPriv);

            const dockRev1 = eng.signListing({
              listingId: "DOCK-USBC-02",
              title: "USB-C 8-Port Dock",
              category: "electronics",
              priceAtomic: "4450",
              zip3: input.zip3,
              geohash: "9q5c",
              delivery: "shipped",
              revision: 1,
              expiresAt: now + 86400,
              photoHash,
              sellerPubkey: merchantPub,
              trustedCircle: false,
            }, merchantPriv);

            // Irrevocable seller-signed SoldOut tombstone at revision 2.
            const dockTomb = eng.signTombstone({
              listingId: "DOCK-USBC-02",
              kind: "SoldOut",
              revision: 2,
              sellerPubkey: merchantPub,
            }, merchantPriv);

            // Rogue indexer tampers price AND attempts higher-revision resurrection of tombstoned item.
            const tamperedLock = { ...lockListing, priceAtomic: "1" };
            const dockResurrectRev3 = eng.signListing({
              listingId: "DOCK-USBC-02",
              title: "USB-C 8-Port Dock (Resurrection Attempt)",
              category: "electronics",
              priceAtomic: "4450",
              zip3: input.zip3,
              geohash: "9q5c",
              delivery: "shipped",
              revision: 3,
              expiresAt: now + 86400,
              photoHash,
              sellerPubkey: merchantPub,
              trustedCircle: false,
            }, merchantPriv);

            const merged = eng.mergeIndexerResults([
              { indexerId: "indexer-alpha", listings: [lockListing], tombstones: [dockTomb] },
              { indexerId: "indexer-beta", listings: [lockListing, peerSameIdListing, dockRev1], tombstones: [] },
              { indexerId: "indexer-rogue", listings: [tamperedLock, dockResurrectRev3], tombstones: [] },
            ], { now });

            // Also verify Doorstep QR custody claim for the 3PL blind-shipped order.
            const doorstep = eng.buildDoorstepPayload({
              txid: input.escrowTxid,
              tranche: 0,
              secret: input.deliverySecret,
            });
            const doorstepVerified = eng.verifyDoorstepClaim(
              doorstep.uri,
              input.escrowTxid,
              0,
              doorstep.deliveryPoint,
            );

            return {
              mergedCount: merged.listings.length,
              mergedKeys: merged.listings.map((l) => `${l.sellerPubkey}:${l.listingId}`).sort(),
              tombstonesApplied: merged.tombstonesApplied.length,
              duplicatesRemoved: merged.duplicatesRemoved,
              quarantined: merged.quarantined,
              doorstepUri: doorstep.uri,
              doorstepVerified: doorstepVerified === true,
            };
            """,
            {
                "merchantPrivHex": DEMO_MERCHANT_PRIV_HEX,
                "peerPrivHex": DEMO_PEER_SELLER_PRIV_HEX,
                "zip3": zip3,
                "nowUnix": now_unix,
                "escrowTxid": escrow_txid,
                "deliverySecret": delivery_secret,
            },
        )

        if classifieds_result["mergedCount"] != 2:
            raise AssertionError(f"expected 2 merged listings (2 distinct sellers), got {classifieds_result}")
        if classifieds_result["tombstonesApplied"] != 1:
            raise AssertionError(f"expected 1 tombstone applied, got {classifieds_result}")
        if not classifieds_result["doorstepVerified"]:
            raise AssertionError(f"doorstep custody QR verification failed: {classifieds_result}")

        summary = {
            "ok": True,
            "stage1_merchant_bridge": {
                "accepted": bridge_out["validation_report"]["accepted"],
                "rejected": bridge_out["validation_report"]["rejected"],
                "freebay_active_listings": len(bridge_out["freebay_bundle"]["listings"]),
                "draft_uris_verified": len(offers),
                "manifest_merkle_root": manifest["merkle_root"],
            },
            "stage2_discovery_indexer": {
                "paid_ad_slots": announce["paid_ad_slots"],
                "initial_query_count": query_resp["count"],
                "post_tombstone_active_ids": active_ids,
                "resurrection_http_status": resurrect_status,
            },
            "stage3_3pl_hub": {
                "origin_zip3": hub_reg["origin_zip3"],
                "remaining_stock_qty": stock_ship["qty"],
                "sla_badge": sla_after["badge"],
                "sla_on_time_bps": sla_after["on_time_bps"],
                "custody_state_digest": custody_digest,
                "return_status": return_receipt["status"],
                "return_mac_verified": True,
            },
            "stage4_classifieds_engine": classifieds_result,
        }
        if verbose:
            print(json.dumps(summary, indent=2, sort_keys=True))
        return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="run_commerce_e2e",
        description="Run the unified Wave 1-5 Mastercoin Commerce E2E demo harness.",
    )
    parser.add_argument("--zip3", default="902", help="3-digit ZIP prefix for local pickup/3PL demo")
    parser.add_argument("--json", action="store_true", help="Print full JSON summary")
    args = parser.parse_args(argv)
    summary = run_e2e(zip3=args.zip3, verbose=args.json)
    if not args.json:
        s1 = summary["stage1_merchant_bridge"]
        s2 = summary["stage2_discovery_indexer"]
        s3 = summary["stage3_3pl_hub"]
        s4 = summary["stage4_classifieds_engine"]
        print("[PASS] Stage 1 merchant-bridge: "
              f"accepted={s1['accepted']} draft_uris={s1['draft_uris_verified']} "
              f"merkle_root={s1['manifest_merkle_root'][:16]}...")
        print("[PASS] Stage 2 discovery-indexer: "
              f"paid_ad_slots={s2['paid_ad_slots']} initial_hits={s2['initial_query_count']} "
              f"post_tombstone={s2['post_tombstone_active_ids']} "
              f"resurrection_status={s2['resurrection_http_status']}")
        print("[PASS] Stage 3 3pl-hub-kit: "
              f"zip3={s3['origin_zip3']} stock={s3['remaining_stock_qty']} "
              f"badge={s3['sla_badge']} return={s3['return_status']} "
              f"custody={s3['custody_state_digest'][:16]}...")
        print("[PASS] Stage 4 classifieds-engine (Node.js): "
              f"merged={s4['mergedCount']} tombstones={s4['tombstonesApplied']} "
              f"quarantined={len(s4['quarantined'])} doorstep_qr={s4['doorstepVerified']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
