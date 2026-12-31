#!/usr/bin/env python3
"""Integration tests for home_services_demo_server.py (stdlib only).

Drives DemoApp.handle directly (no sockets needed). Uses the real
mastercoin-home-demo CLI when available (HOME_DEMO_BIN or
rust/target/release/mastercoin-home-demo[.exe]); otherwise the CLI-flow
tests are skipped and print NOT TESTED.

Run: python3 -m pytest contrib/mastercoin/tools/test_home_services_demo_server.py
or:  python3 contrib/mastercoin/tools/test_home_services_demo_server.py
"""
from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import home_services_demo_server as srv

REPO = Path(__file__).resolve().parents[3]
HOST = {"host": "127.0.0.1:8734"}


def find_bin() -> Path | None:
    env = os.environ.get("HOME_DEMO_BIN")
    if env and Path(env).is_file():
        return Path(env)
    for name in ("mastercoin-home-demo", "mastercoin-home-demo.exe"):
        p = REPO / "rust" / "target" / "release" / name
        if p.is_file():
            return p
    return None


BIN = find_bin()
NEEDS_CLI = unittest.skipUnless(
    BIN, "mastercoin-home-demo binary not built (NOT TESTED: CLI flow)")


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="home_demo_srv_")
        self.addCleanup(self.tmp.cleanup)
        self.app = srv.DemoApp(BIN or Path("mastercoin-home-demo-missing"),
                               Path(self.tmp.name) / "data",
                               REPO / "web" / "home-services-demo",
                               token="test-token")
        self.auth = {**HOST, "x-demo-token": "test-token",
                     "origin": "http://127.0.0.1:8734"}

    def call(self, method, path, headers=None, payload=None, raw=None):
        body = raw if raw is not None else (
            json.dumps(payload).encode() if payload is not None else b"")
        status, _hdrs, out = self.app.handle(method, path, headers or HOST, body)
        try:
            return status, json.loads(out.decode())
        except ValueError:
            return status, {"_raw": out.decode(errors="replace")[:200]}

    def create(self):
        status, view = self.call("POST", "/api/installations", self.auth, {
            "property_ref": "UNIT-42-ELM-ST",
            "record_text": "installation record: heat pump fitted"})
        self.assertEqual(status, 201, view)
        self.assertNotIn("issuer.key", json.dumps(view))
        return view


class TestNegativesNoCli(Base):
    def test_bad_origin_rejected(self):
        status, _ = self.call("POST", "/api/installations",
                              {**self.auth, "origin": "http://evil.example"},
                              {"property_ref": "X1", "record_text": "r"})
        self.assertEqual(status, 403)

    def test_bad_token_and_bad_host_rejected(self):
        status, _ = self.call("POST", "/api/installations",
                              {**HOST, "x-demo-token": "wrong"},
                              {"property_ref": "X1", "record_text": "r"})
        self.assertEqual(status, 403)
        status, _ = self.call("GET", "/api/bootstrap", {"host": "evil.example"})
        self.assertEqual(status, 403)

    def test_unknown_record_warranty_transfer_verify(self):
        for action in ("warranty", "transfer", "verify"):
            payload = {"warranty_id": "W1", "category": "hvac",
                       "transferable": True, "terms_text": "t"} \
                if action == "warranty" else {}
            status, body = self.call(
                "POST", f"/api/installations/deadbeef00/{action}", self.auth, payload)
            self.assertEqual(status, 400, (action, body))

    def test_path_traversal_rejected(self):
        status, _ = self.call("GET", "/../home_services_demo_server.py", HOST)
        self.assertEqual(status, 404)
        status, body = self.call("POST", "/api/installations", self.auth, {
            "property_ref": "../../etc/passwd", "record_text": "r"})
        self.assertEqual(status, 400, body)
        status, _ = self.call("GET", "/api/installations/..%2f..%2fsecret", HOST)
        self.assertIn(status, (400, 404))

    def test_oversize_and_bad_json_rejected(self):
        status, _ = self.call("POST", "/api/installations", self.auth,
                              raw=b"x" * (srv.MAX_BODY + 1))
        self.assertEqual(status, 413)
        status, _ = self.call("POST", "/api/installations", self.auth, raw=b"{nope")
        self.assertEqual(status, 400)


@NEEDS_CLI
class TestFlow(Base):
    def test_create_issue_transfer_verify(self):
        view = self.create()
        iid = view["id"]
        self.assertEqual(view["anchor_label"], "not anchored")
        self.assertFalse(view["anchored"])
        self.assertEqual(len(view["record"]["file_sha256"]), 64)

        status, view = self.call("POST", f"/api/installations/{iid}/warranty",
                                 self.auth, {
                                     "warranty_id": "W1", "category": "hvac",
                                     "transferable": True,
                                     "terms_text": "hvac coverage terms"})
        self.assertEqual(status, 200, view)
        status, view = self.call("POST", f"/api/installations/{iid}/warranty",
                                 self.auth, {
                                     "warranty_id": "W2", "category": "roof",
                                     "transferable": False,
                                     "terms_b64": base64.b64encode(
                                         b"roof terms").decode()})
        self.assertEqual(status, 200, view)
        by_id = {w["warranty_id"]: w for w in view["warranties"]}
        self.assertEqual(by_id["W1"]["status"], "active")

        status, view = self.call("POST", f"/api/installations/{iid}/transfer",
                                 self.auth, {})
        self.assertEqual(status, 200, view)
        # transferable stays active; non-transferable becomes void
        by_id = {w["warranty_id"]: w for w in view["warranties"]}
        self.assertEqual(by_id["W1"]["status"], "active")
        self.assertEqual(by_id["W2"]["status"], "void_on_transfer")
        self.assertEqual(len(view["transfers"]), 1)

        status, view = self.call("POST", f"/api/installations/{iid}/verify",
                                 self.auth, {})
        self.assertEqual(status, 200, view)
        self.assertEqual(view["verification"]["status"], "verified")

        # reload keeps state (fresh app over same data dir)
        app2 = srv.DemoApp(BIN, self.app.data_dir,
                           REPO / "web" / "home-services-demo", token="t2")
        status, _h, out = app2.handle(
            "GET", f"/api/installations/{iid}", dict(HOST), b"")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(out)["owner_pubkey"], view["owner_pubkey"])

        # tampered stored attestation fails CLI verification
        att = Path(self.tmp.name) / "data" / "inst" / iid / "attestation.json"
        bad = att.read_text().replace('"category":"hvac"', '"category":"evil"')
        badf = Path(self.tmp.name) / "bad.json"
        badf.write_text(bad)
        p = subprocess.run([str(BIN), "verify", "--attestation", str(badf)],
                           capture_output=True, text=True)
        self.assertNotEqual(p.returncode, 0)

    def test_anchor_check_not_found_stays_unanchored(self):
        view = self.create()
        iid = view["id"]
        status, view = self.call("POST", f"/api/installations/{iid}/anchor-check",
                                 self.auth, {"txid": "00" * 32})
        self.assertEqual(status, 200, view)
        self.assertFalse(view["anchored"])
        self.assertEqual(view["anchor_check"], "TX NOT FOUND")
        # bad txid shape
        status, _ = self.call("POST", f"/api/installations/{iid}/anchor-check",
                              self.auth, {"txid": "not-a-txid"})
        self.assertEqual(status, 400)

    def test_no_private_keys_leak(self):
        view = self.create()
        blob = json.dumps(view).lower()
        self.assertNotIn(".key", blob)
        data = Path(self.tmp.name) / "data" / "inst" / view["id"]
        # keys exist on disk only, never in API output
        self.assertTrue((data / "keys" / "issuer.key").is_file())


if __name__ == "__main__":
    if not BIN:
        print("NOT TESTED: mastercoin-home-demo binary not found; "
              "CLI-flow tests skipped (build it and re-run)")
    unittest.main(verbosity=2)
