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
import io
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

    def test_host_exact_match_rejects_suffix_and_lookalikes(self):
        bad_hosts = [
            "localhost.attacker.example", "localhost.evil.example",
            "127.0.0.1.attacker.example", "127.0.0.1.evil.example",
            "localhostattacker.example", "127.0.0.10", "127.0.0.10:8734",
            "evil.example", "localhost:", "localhost:abc",
            "127.0.0.1:abc", "127.0.0.1:8734:extra", "[::1",
            "::1", "localhost.:8734", "127.0.0.1.:8734",
        ]
        for host in bad_hosts:
            with self.subTest(host=host):
                status, _ = self.call("GET", "/api/bootstrap", {"host": host})
                self.assertEqual(status, 403)
                status, _ = self.call("GET", "/", {"host": host})
                self.assertEqual(status, 403)
                status, _ = self.call(
                    "POST", "/api/installations",
                    {"host": host, "x-demo-token": "test-token"},
                    {"property_ref": "X1", "record_text": "r"})
                self.assertEqual(status, 403)

    def test_host_exact_match_allows_loopback_with_optional_port(self):
        good_hosts = [
            "127.0.0.1", "127.0.0.1:8734", "localhost", "localhost:8734",
            "[::1]", "[::1]:8734", "LOCALHOST:8734",
        ]
        for host in good_hosts:
            with self.subTest(host=host):
                status, body = self.call("GET", "/api/bootstrap", {"host": host})
                self.assertEqual(status, 200, body)
                self.assertIn("token", body)

    def _call_handler(self, content_length, body=b""):
        # Drive Handler._go over in-memory streams (no listening socket),
        # with a declared Content-Length but an unread body: a correct
        # handler rejects on the header alone, without reading the body.
        from email.message import Message
        handler = object.__new__(srv.make_handler(self.app))
        handler.rfile = io.BytesIO(body)
        handler.wfile = io.BytesIO()
        handler.path = "/api/installations"
        handler.requestline = "POST /api/installations HTTP/1.1"
        handler.request_version = "HTTP/1.1"
        handler.command = "POST"
        handler.client_address = ("127.0.0.1", 0)
        handler.server = None
        handler.close_connection = False
        headers = Message()
        headers["Host"] = "127.0.0.1"
        headers["Content-Length"] = content_length
        headers["X-Demo-Token"] = "test-token"
        handler.headers = headers
        handler._go("POST")
        raw = handler.wfile.getvalue().decode("iso-8859-1")
        status = int(raw.split(" ", 2)[1])
        head = raw.split("\r\n\r\n", 1)[0].lower()
        return status, head, handler

    def test_handler_oversize_content_length_413_and_closes(self):
        status, head, handler = self._call_handler(
            str(srv.MAX_BODY + 1), body=b"x" * 64)
        self.assertEqual(status, 413)
        self.assertIn("connection: close", head)
        self.assertTrue(handler.close_connection)
        self.assertEqual(handler.rfile.tell(), 0)

    def test_handler_invalid_or_negative_content_length_400(self):
        for bad in ("abc", "-1", "1.5"):
            with self.subTest(content_length=bad):
                status, head, handler = self._call_handler(bad, body=b"{}")
                self.assertEqual(status, 400)
                self.assertIn("connection: close", head)
                self.assertTrue(handler.close_connection)
                self.assertEqual(handler.rfile.tell(), 0)

    def test_save_meta_is_atomic_and_leaves_no_temp_file(self):
        meta = {"id": "abc123", "property_ref": "X1", "owner_pubkey": "o",
                "anchor_txid": "", "anchored": False}
        self.app._save_meta(meta)
        d = self.app._inst_dir("abc123")
        self.assertEqual(self.app._load_meta("abc123")["property_ref"], "X1")
        self.assertEqual([p.name for p in d.iterdir()], ["meta.json"])
        meta["property_ref"] = "X2"
        self.app._save_meta(meta)
        self.assertEqual(self.app._load_meta("abc123")["property_ref"], "X2")
        self.assertEqual([p.name for p in d.iterdir()], ["meta.json"])

    @staticmethod
    def _dcan_tx(merkle_root, profile_digest, epoch_seq, entry_count):
        dcan = (b"DCAN" + bytes([1]) + epoch_seq.to_bytes(8, "big")
                + entry_count.to_bytes(4, "big")
                + bytes.fromhex(merkle_root) + bytes.fromhex(profile_digest))
        pushed = b"omni" + b"\x00\x00\x00\xc8" + dcan
        script = bytes([0x6A, len(pushed)]) + pushed
        return {"confirmations": 1,
                "outputs": [{"script_hex": script.hex()}]}

    def test_anchor_check_compares_all_dcan_fields(self):
        expected = {"merkle_root": "aa" * 32, "profile_digest": "bb" * 16,
                    "epoch_seq": 7, "entry_count": 3}
        iid = "abc123"
        d = self.app._inst_dir(iid)
        d.mkdir(parents=True, exist_ok=True)
        (d / "passport.json").write_text(
            json.dumps({"owner_pubkey": "00" * 33}), encoding="utf-8")
        self.app._save_meta({"id": iid, "property_ref": "X1",
                             "owner_pubkey": "00" * 33,
                             "anchor_txid": "", "anchored": False})
        self.app.cli = lambda _args: dict(expected)

        def check(tx):
            return self.app.anchor_check(iid, {"txid": "00" * 32},
                                         fetcher=lambda _txid: tx)

        good = self._dcan_tx(expected["merkle_root"],
                             expected["profile_digest"],
                             expected["epoch_seq"], expected["entry_count"])
        view = check(good)
        self.assertEqual(view["anchor_check"], "MATCH", view)
        self.assertTrue(view["anchored"])

        mutations = [
            ("merkle_root", "ff" * 32), ("profile_digest", "ee" * 16),
            ("epoch_seq", 8), ("entry_count", 4),
        ]
        for field, bad_value in mutations:
            with self.subTest(field=field):
                meta = self.app._load_meta(iid)
                meta["anchored"] = False
                meta["anchor_txid"] = ""
                self.app._save_meta(meta)
                values = dict(expected)
                values[field] = bad_value
                tx = self._dcan_tx(values["merkle_root"],
                                   values["profile_digest"],
                                   values["epoch_seq"], values["entry_count"])
                view = check(tx)
                self.assertEqual(view["anchor_check"], "MISMATCH", view)
                self.assertFalse(view["anchored"])
                self.assertFalse(self.app._load_meta(iid)["anchored"])

    def test_anchor_check_rejects_nan_and_reads_multi_opreturn(self):
        expected = {"merkle_root": "aa" * 32, "profile_digest": "bb" * 16,
                    "epoch_seq": 7, "entry_count": 3}
        iid = "abc124"
        d = self.app._inst_dir(iid)
        d.mkdir(parents=True, exist_ok=True)
        (d / "passport.json").write_text(
            json.dumps({"owner_pubkey": "00" * 33}), encoding="utf-8")
        self.app._save_meta({"id": iid, "property_ref": "X1",
                             "owner_pubkey": "00" * 33,
                             "anchor_txid": "", "anchored": False})
        self.app.cli = lambda _args: dict(expected)
        good = self._dcan_tx(expected["merkle_root"],
                             expected["profile_digest"],
                             expected["epoch_seq"], expected["entry_count"])
        nan_tx = {**good, "confirmations": float("nan")}
        view = self.app.anchor_check(iid, {"txid": "00" * 32},
                                     fetcher=lambda _t: nan_tx)
        self.assertEqual(view["anchor_check"], "NOT CONFIRMED", view)
        self.assertFalse(view["anchored"])
        inf_tx = {**good, "confirmations": float("inf")}
        view = self.app.anchor_check(iid, {"txid": "00" * 32},
                                     fetcher=lambda _t: inf_tx)
        self.assertEqual(view["anchor_check"], "NOT CONFIRMED", view)
        # Omni Class C split across two OP_RETURN outputs must concatenate.
        dcan = (b"DCAN" + bytes([1]) + (7).to_bytes(8, "big")
                + (3).to_bytes(4, "big") + bytes.fromhex(expected["merkle_root"])
                + bytes.fromhex(expected["profile_digest"]))
        omni = b"\x00\x00\x00\xc8" + dcan
        part1, part2 = omni[:30], omni[30:]
        s1 = bytes([0x6A, 4 + len(part1)]) + b"omni" + part1
        s2 = bytes([0x6A, 4 + len(part2)]) + b"omni" + part2
        multi = {"confirmations": 1,
                 "outputs": [{"script_hex": s1.hex()}, {"script_hex": s2.hex()}]}
        view = self.app.anchor_check(iid, {"txid": "00" * 32},
                                     fetcher=lambda _t: multi)
        self.assertEqual(view["anchor_check"], "MATCH", view)
        # Pre-extracted Class C payloads are accepted too.
        meta = self.app._load_meta(iid)
        meta["anchored"] = False
        meta["anchor_txid"] = ""
        self.app._save_meta(meta)
        via_payloads = {"confirmations": 1,
                        "omni_class_c_payloads": [{"payload": omni.hex()}]}
        view = self.app.anchor_check(iid, {"txid": "00" * 32},
                                     fetcher=lambda _t: via_payloads)
        self.assertEqual(view["anchor_check"], "MATCH", view)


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

    def test_issue_warranty_resets_stale_anchor(self):
        view = self.create()
        iid = view["id"]
        status, view = self.call("POST", f"/api/installations/{iid}/warranty",
                                 self.auth, {"warranty_id": "W1", "category": "hvac",
                                             "transferable": True, "terms_text": "t"})
        self.assertEqual(status, 200, view)
        meta = self.app._load_meta(iid)
        meta["anchored"] = True
        meta["anchor_txid"] = "ab" * 32
        self.app._save_meta(meta)
        status, view = self.call("POST", f"/api/installations/{iid}/warranty",
                                 self.auth, {"warranty_id": "W2", "category": "roof",
                                             "transferable": True, "terms_text": "t2"})
        self.assertEqual(status, 200, view)
        self.assertFalse(view["anchored"], view)
        self.assertEqual(view["anchor_txid"], "")
        self.assertEqual(view["anchor_label"], "not anchored")

    def test_verify_rejects_tampered_record(self):
        view = self.create()
        iid = view["id"]
        d = Path(self.tmp.name) / "data" / "inst" / iid
        (d / "record.bin").write_bytes(b"TAMPERED RECORD BYTES")
        status, body = self.call("POST", f"/api/installations/{iid}/verify",
                                 self.auth, {})
        self.assertEqual(status, 400, body)
        self.assertIn("record", body["error"])

    def test_transfer_tolerates_stale_next_owner_key(self):
        view = self.create()
        iid = view["id"]
        status, view = self.call("POST", f"/api/installations/{iid}/warranty",
                                 self.auth, {"warranty_id": "W1", "category": "hvac",
                                             "transferable": True, "terms_text": "t"})
        self.assertEqual(status, 200, view)
        d = Path(self.tmp.name) / "data" / "inst" / iid
        (d / "keys" / "owner-1.key").write_text("stale partial key")
        status, view = self.call("POST", f"/api/installations/{iid}/transfer",
                                 self.auth, {})
        self.assertEqual(status, 200, view)
        self.assertEqual(len(view["transfers"]), 1)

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
        self.assertNotIn("salt_hex", blob)
        data = Path(self.tmp.name) / "data" / "inst" / view["id"]
        # keys exist on disk only, never in API output
        self.assertTrue((data / "keys" / "issuer.key").is_file())


if __name__ == "__main__":
    if not BIN:
        print("NOT TESTED: mastercoin-home-demo binary not found; "
              "CLI-flow tests skipped (build it and re-run)")
    unittest.main(verbosity=2)
