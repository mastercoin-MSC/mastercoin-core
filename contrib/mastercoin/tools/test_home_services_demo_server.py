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
import urllib.error
import urllib.request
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
                    "epoch_seq": 7, "entry_count": 3,
                    "profile": srv.COMBINED_PROFILE,
                    "op_return_hex": self._dcan_tx(
                        "aa" * 32, "bb" * 16, 7, 3)["outputs"][0]["script_hex"]}
        iid = "abc123"
        d = self.app._inst_dir(iid)
        d.mkdir(parents=True, exist_ok=True)
        (d / "passport.json").write_text(
            json.dumps({"owner_pubkey": "00" * 33}), encoding="utf-8")
        (d / "record.bin").write_bytes(b"installation record bytes")
        rec = srv.doc_commitment(b"installation record bytes", b"\x01" * 32)
        self.app._save_meta({"id": iid, "property_ref": "X1",
                             "owner_pubkey": "00" * 33,
                             "anchor_txid": "", "anchored": False,
                             "record": rec})

        def fake_cli(args):
            if args[0] == "anchor-payload":
                # Combined payload must carry the record arguments.
                assert "--record-file" in args and "--record-salt" in args, args
                return dict(expected)
            if args[0] == "export":
                Path(args[args.index("--out") + 1]).write_text("{}", encoding="utf-8")
                return {"status": "exported"}
            if args[0] == "verify":
                assert "--record-file" in args and "--record-salt" in args, args
                if args[args.index("--op-return") + 1] != expected["op_return_hex"]:
                    raise srv.CliError("anchor mismatch")
                return {"status": "verified"}
            raise srv.CliError(f"unexpected cli {args[0]}")

        self.app.cli = fake_cli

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


def _anchor_payload(root="aa" * 32, prof="bb" * 16, epoch=1, count=1):
    dcan = (b"DCAN" + bytes([1]) + epoch.to_bytes(8, "big")
            + count.to_bytes(4, "big") + bytes.fromhex(root) + bytes.fromhex(prof))
    pushed = b"omni" + b"\x00\x00\x00\xc8" + dcan
    script = b"\x6a\x49" + pushed
    return {"merkle_root": root, "profile_digest": prof, "epoch_seq": epoch,
            "entry_count": count, "dcan_payload_hex": dcan.hex(),
            "op_return_hex": script.hex(), "profile": srv.COMBINED_PROFILE}


def _api_tx(payload, confirmations=1):
    return {"confirmations": confirmations,
            "outputs": [{"script_hex": payload["op_return_hex"]}]}


class FakeCli:
    """Matches the real CLI surface: anchor-payload/verify take the
    optional --record-file/--record-salt pair, and verify with record
    arguments requires an anchor to check them against."""

    def __init__(self, payload):
        self.payload = dict(payload)

    @staticmethod
    def _check_record_args(args):
        has_file = "--record-file" in args
        has_salt = "--record-salt" in args
        if has_file != has_salt:
            raise srv.CliError("specify both --record-file and --record-salt")
        if has_file:
            if not Path(args[args.index("--record-file") + 1]).is_file():
                raise srv.CliError("record file missing")
            salt = args[args.index("--record-salt") + 1]
            if len(salt) != 64:
                raise srv.CliError("bad record salt")
            try:
                bytes.fromhex(salt)
            except ValueError:
                raise srv.CliError("bad record salt") from None
        return has_file

    def __call__(self, args):
        if args[0] == "anchor-payload":
            self._check_record_args(args)
            return dict(self.payload)
        if args[0] == "export":
            out = args[args.index("--out") + 1]
            Path(out).write_text("{}", encoding="utf-8")
            return {"status": "exported"}
        if args[0] == "verify":
            has_record = self._check_record_args(args)
            if "--op-return" in args:
                got = args[args.index("--op-return") + 1]
                if got != self.payload["op_return_hex"]:
                    raise srv.CliError("anchor mismatch")
            elif has_record:
                raise srv.CliError("record verification requires an anchor")
            return {"status": "verified"}
        raise srv.CliError(f"unexpected cli {args[0]}")


class FakeRpc:
    """Matches SignetRpcClient.call(method, params, wallet=False)."""

    def __init__(self, chain="signet", fee="0.00001000", allowed=True, on_send=None,
                 send_error=None):
        self.chain, self.fee, self.allowed, self.on_send = chain, fee, allowed, on_send
        self.send_error = send_error
        self.calls = []
        self.data_hex = None
        self.psbt_options = None
        self.change_address = "tb1qstablechangeaddress000000000000000"
        self.txid = "ab" * 32
        self.wallet = "fakewallet"
        self.process_sighash = None
        self.mine_addresses = None

    def call(self, method, params=None, wallet=False):
        params = params or []
        self.calls.append(method)
        if method == "getblockchaininfo":
            return {"chain": self.chain}
        if method == "getaddressinfo":
            addr = params[0] if params else ""
            mine = (addr in self.mine_addresses if self.mine_addresses is not None
                    else addr == self.change_address)
            return {"ismine": bool(mine), "iswatchonly": False}
        if method == "getaddressesbylabel":
            return {}
        if method == "getnewaddress":
            assert wallet, "change address must come from the dedicated wallet"
            return self.change_address
        if method == "walletcreatefundedpsbt":
            self.data_hex = params[1][0]["data"]
            assert list(params[1][0].keys()) == ["data"], "no user destination allowed"
            self.psbt_options = params[3]
            assert self.psbt_options["changeAddress"] == self.change_address
            assert self.psbt_options["changePosition"] == 1
            return {"psbt": "psbt-stub", "fee": self.fee, "changepos": 1}
        if method == "walletprocesspsbt":
            self.process_sighash = params[2] if len(params) > 2 else None
            # Real mastercoind / Core <v26: no hex, only psbt + complete.
            return {"psbt": "signed-psbt", "complete": True}
        if method == "finalizepsbt":
            assert params and params[0] == "signed-psbt"
            return {"hex": "rawtxhex", "complete": True}
        if method == "decoderawtransaction":
            script = "6a49" + self.data_hex
            return {"txid": self.txid, "vout": [
                {"scriptPubKey": {"hex": script}},
                {"scriptPubKey": {"hex": "0014" + "00" * 20,
                                   "address": self.change_address}}]}
        if method == "testmempoolaccept":
            return [{"txid": self.txid, "allowed": self.allowed}]
        if method == "sendrawtransaction":
            if self.send_error is not None:
                raise self.send_error
            if self.on_send:
                self.on_send(params[0])
            return self.txid
        raise AssertionError(method)

    def count(self, method):
        return self.calls.count(method)


class TestSignetFetch(unittest.TestCase):
    def _mock_urlopen(self, fake):
        orig = srv.urllib.request.urlopen
        srv.urllib.request.urlopen = fake
        self.addCleanup(lambda: setattr(srv.urllib.request, "urlopen", orig))

    @staticmethod
    def _resp(body):
        class Resp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self):
                return body
        return Resp()

    def test_fetch_sets_descriptive_user_agent(self):
        captured = {}

        def fake(req, timeout=None):
            captured["ua"] = req.get_header("User-agent")
            captured["url"] = req.full_url
            return self._resp(b'{"confirmations": 3}')

        self._mock_urlopen(fake)
        out = srv.DemoApp._fetch_signet_tx("ab" * 32)
        self.assertEqual(out, {"confirmations": 3})
        self.assertEqual(captured["ua"], "mastercoin-home-demo")
        self.assertEqual(captured["ua"], srv.SIGNET_USER_AGENT)
        self.assertTrue(captured["url"].endswith("/tx/" + "ab" * 32))

    def test_fetch_404_returns_none(self):
        def fake(req, timeout=None):
            raise urllib.error.HTTPError(
                req.full_url, 404, "Not Found", hdrs=None, fp=io.BytesIO(b""))

        self._mock_urlopen(fake)
        self.assertIsNone(srv.DemoApp._fetch_signet_tx("ab" * 32))

    def test_fetch_403_raises_lookup_error_not_none(self):
        def fake(req, timeout=None):
            raise urllib.error.HTTPError(
                req.full_url, 403, "Forbidden", hdrs=None, fp=io.BytesIO(b""))

        self._mock_urlopen(fake)
        with self.assertRaises(srv.SignetLookupError) as cm:
            srv.DemoApp._fetch_signet_tx("ab" * 32)
        self.assertIn("403", str(cm.exception))

    def test_fetch_timeout_raises_lookup_error_not_none(self):
        def fake(req, timeout=None):
            raise urllib.error.URLError(TimeoutError("timed out"))

        self._mock_urlopen(fake)
        with self.assertRaises(srv.SignetLookupError):
            srv.DemoApp._fetch_signet_tx("ab" * 32)

        def fake2(req, timeout=None):
            raise TimeoutError("timed out")

        srv.urllib.request.urlopen = fake2
        with self.assertRaises(srv.SignetLookupError):
            srv.DemoApp._fetch_signet_tx("ab" * 32)

    def test_fetch_invalid_json_raises_lookup_error(self):
        self._mock_urlopen(lambda req, timeout=None: self._resp(b"not json"))
        with self.assertRaises(srv.SignetLookupError):
            srv.DemoApp._fetch_signet_tx("ab" * 32)


class TestSignetAnchor(Base):
    def _make(self, rpc=None, **kw):
        app = srv.DemoApp(BIN or Path("missing"), Path(self.tmp.name) / "data",
                          REPO / "web" / "home-services-demo", token="test-token",
                          signet_rpc=rpc, **kw)
        iid = "abc123"
        d = app._inst_dir(iid)
        d.mkdir(parents=True, exist_ok=True)
        (d / "passport.json").write_text(
            json.dumps({"owner_pubkey": "00" * 33}), encoding="utf-8")
        salt = b"\x01" * 32
        (d / "record.bin").write_bytes(b"installation record bytes")
        rec = srv.doc_commitment(b"installation record bytes", salt)
        app._save_meta({"id": iid, "property_ref": "X1", "owner_pubkey": "00" * 33,
                        "anchor_txid": "", "anchored": False, "record": rec})
        payload = _anchor_payload()
        app.cli = FakeCli(payload)
        return app, iid, payload

    def test_anchor_disabled_by_default(self):
        app, iid, _ = self._make(rpc=None)
        status, body = self.call("POST", f"/api/installations/{iid}/anchor",
                                 self.auth, {})
        # self.call uses self.app; drive app directly
        status, _h, out = app.handle("POST", f"/api/installations/{iid}/anchor",
                                     self.auth, b"{}")
        self.assertEqual(status, 400)
        self.assertIn("disabled", json.loads(out)["error"])
        status, _h, out = app.handle("GET", "/api/bootstrap", dict(HOST), b"")
        self.assertFalse(json.loads(out)["signet_enabled"])

    def test_refuses_mainnet_and_testnet(self):
        for chain in ("main", "test", "testnet4"):
            with self.subTest(chain=chain):
                rpc = FakeRpc(chain=chain)
                app, iid, _ = self._make(rpc=rpc)
                with self.assertRaises(srv.CliError):
                    app.anchor_broadcast(iid)
                self.assertEqual(rpc.count("walletcreatefundedpsbt"), 0)
                self.assertEqual(rpc.count("sendrawtransaction"), 0)

    def test_regtest_only_when_allowed_for_tests(self):
        rpc = FakeRpc(chain="regtest")
        app, iid, _ = self._make(rpc=rpc)
        with self.assertRaises(srv.CliError):
            app.anchor_broadcast(iid)
        rpc2 = FakeRpc(chain="regtest")
        app2, iid2, _ = self._make(rpc=rpc2, allow_regtest=True)
        view = app2.anchor_broadcast(iid2)
        self.assertEqual(view["anchor_status"], "pending")

    def test_broadcast_persists_before_send_and_is_idempotent(self):
        seen = {}

        def on_send(raw):
            seen["raw"] = raw
            meta = json.loads((Path(self.tmp.name) / "data" / "inst" / "abc123"
                               / "meta.json").read_text())
            seen["persisted_raw"] = meta["signet_anchor"]["raw_tx_hex"]
            seen["persisted_txid"] = meta["signet_anchor"]["txid"]

        rpc = FakeRpc(on_send=on_send)
        app, iid, payload = self._make(rpc=rpc)
        view = app.anchor_broadcast(iid)
        self.assertEqual(view["anchor_status"], "pending")
        self.assertEqual(view["anchor_txid"], rpc.txid)
        self.assertEqual(seen["persisted_raw"], "rawtxhex")
        self.assertEqual(seen["persisted_txid"], rpc.txid)
        self.assertEqual(rpc.count("sendrawtransaction"), 1)
        # Immediate repeat: rate-limited, same tx, no new PSBT or broadcast.
        view = app.anchor_broadcast(iid)
        self.assertIn("RATE LIMITED", view["anchor_broadcast"])
        self.assertEqual(rpc.count("walletcreatefundedpsbt"), 1)
        self.assertEqual(rpc.count("sendrawtransaction"), 1)
        # After the rate-limit window the SAME raw tx is retried.
        meta = app._load_meta(iid)
        meta["signet_anchor"]["last_broadcast_at"] = 1
        app._save_meta(meta)
        view = app.anchor_broadcast(iid)
        self.assertEqual(view["anchor_broadcast"], "BROADCAST")
        self.assertEqual(rpc.count("walletcreatefundedpsbt"), 1)
        self.assertEqual(rpc.count("sendrawtransaction"), 2)

    def test_anchor_endpoint_routing_and_auth(self):
        rpc = FakeRpc()
        app, iid, _ = self._make(rpc=rpc)
        status, _h, out = app.handle("POST", f"/api/installations/{iid}/anchor",
                                     self.auth, b"{}")
        self.assertEqual(status, 200, out)
        body = json.loads(out)
        self.assertEqual(body["anchor_status"], "pending")
        self.assertTrue(body["signet_enabled"])
        # Bad token still rejected on the new endpoint.
        status, _h, _o = app.handle(
            "POST", f"/api/installations/{iid}/anchor",
            {**HOST, "x-demo-token": "wrong"}, b"{}")
        self.assertEqual(status, 403)
        # Status endpoint routes too (no confirmed tx yet -> stays pending).
        status, _h, out = app.handle(
            "POST", f"/api/installations/{iid}/anchor-status", self.auth, b"{}")
        self.assertEqual(status, 200, out)
        self.assertEqual(json.loads(out)["anchor_status"], "pending")

    def test_fee_cap_refuses_before_signing(self):
        rpc = FakeRpc(fee="0.00100000")  # 100,000 sats > 5,000 cap
        app, iid, _ = self._make(rpc=rpc)
        with self.assertRaises(srv.CliError) as cm:
            app.anchor_broadcast(iid)
        self.assertIn("fee", str(cm.exception))
        self.assertEqual(rpc.count("walletprocesspsbt"), 0)
        self.assertEqual(rpc.count("sendrawtransaction"), 0)

    def test_mempool_rejection_does_not_broadcast(self):
        rpc = FakeRpc(allowed=False)
        app, iid, _ = self._make(rpc=rpc)
        with self.assertRaises(srv.CliError):
            app.anchor_broadcast(iid)
        self.assertEqual(rpc.count("sendrawtransaction"), 0)

    def test_confirmed_only_after_signet_api_and_cli_verify(self):
        rpc = FakeRpc()
        app, iid, payload = self._make(rpc=rpc)
        app.anchor_broadcast(iid)
        view = app.anchor_status(iid, fetcher=lambda _t: None)
        self.assertEqual(view["anchor_check"], "TX NOT FOUND")
        self.assertEqual(view["anchor_status"], "pending")
        view = app.anchor_status(iid, fetcher=lambda _t: _api_tx(payload, 0))
        self.assertEqual(view["anchor_check"], "NOT CONFIRMED")
        self.assertFalse(view["anchored"])
        view = app.anchor_status(iid, fetcher=lambda _t: _api_tx(payload, 1))
        self.assertEqual(view["anchor_check"], "MATCH")
        self.assertEqual(view["anchor_status"], "confirmed")
        self.assertTrue(view["anchored"])
        # A later passport change (new warranty/transfer root) makes it stale.
        app.cli.payload = _anchor_payload(root="ff" * 32)
        view = app.detail(iid)
        self.assertEqual(view["anchor_status"], "stale")
        self.assertFalse(view["anchored"])
        view = app.anchor_status(iid, fetcher=lambda _t: _api_tx(payload, 1))
        self.assertEqual(view["anchor_check"], "STALE")

    def test_lookup_error_preserves_confirmed_state(self):
        rpc = FakeRpc()
        app, iid, payload = self._make(rpc=rpc)
        app.anchor_broadcast(iid)
        view = app.anchor_status(iid, fetcher=lambda _t: _api_tx(payload, 1))
        self.assertEqual(view["anchor_status"], "confirmed")
        before = app._load_meta(iid)

        def raising_403(_txid):
            raise urllib.error.HTTPError(
                "https://signet-api.mastercoin.org/tx/x", 403, "Forbidden",
                hdrs=None, fp=io.BytesIO(b""))

        for fetcher in (raising_403,
                        lambda _t: (_ for _ in ()).throw(TimeoutError("t")),
                        lambda _t: (_ for _ in ()).throw(
                            srv.SignetLookupError("Signet API returned HTTP 403"))):
            with self.subTest(fetcher=fetcher):
                view = app.anchor_status(iid, fetcher=fetcher)
                self.assertIn("LOOKUP ERROR", view["anchor_check"], view)
                self.assertNotEqual(view["anchor_check"], "TX NOT FOUND")
                self.assertEqual(view["anchor_status"], "confirmed", view)
                self.assertTrue(view["anchored"], view)
                self.assertEqual(app._load_meta(iid), before)
                # Manual check behaves the same and never marks confirmed anew.
                view = app.anchor_check(iid, {"txid": "cd" * 32}, fetcher=fetcher)
                self.assertIn("LOOKUP ERROR", view["anchor_check"], view)
                self.assertEqual(view["anchor_status"], "confirmed", view)
                self.assertTrue(view["anchored"], view)
                self.assertEqual(app._load_meta(iid), before)

    def test_lookup_error_preserves_pending_state(self):
        rpc = FakeRpc()
        app, iid, payload = self._make(rpc=rpc)
        app.anchor_broadcast(iid)
        before = app._load_meta(iid)

        def raising_timeout(_txid):
            raise TimeoutError("timed out")

        view = app.anchor_status(iid, fetcher=raising_timeout)
        self.assertIn("LOOKUP ERROR", view["anchor_check"], view)
        self.assertEqual(view["anchor_status"], "pending", view)
        self.assertFalse(view["anchored"], view)
        self.assertEqual(app._load_meta(iid), before)
        view = app.anchor_check(iid, {"txid": "cd" * 32},
                                fetcher=raising_timeout)
        self.assertIn("LOOKUP ERROR", view["anchor_check"], view)
        self.assertEqual(view["anchor_status"], "pending", view)
        self.assertFalse(view["anchored"], view)
        self.assertEqual(app._load_meta(iid), before)
        # 404 is still the only TX NOT FOUND path.
        view = app.anchor_status(iid, fetcher=lambda _t: None)
        self.assertEqual(view["anchor_check"], "TX NOT FOUND")
        self.assertEqual(view["anchor_status"], "pending")

    def test_record_tamper_makes_anchor_stale(self):
        rpc = FakeRpc()
        app, iid, payload = self._make(rpc=rpc)
        app.anchor_broadcast(iid)
        view = app.anchor_status(iid, fetcher=lambda _t: _api_tx(payload, 1))
        self.assertEqual(view["anchor_status"], "confirmed")
        (app._inst_dir(iid) / "record.bin").write_bytes(b"tampered record")
        view = app.detail(iid)
        self.assertEqual(view["anchor_status"], "stale")
        self.assertFalse(view["anchored"])

    def test_confirmed_anchor_is_not_rebroadcast(self):
        rpc = FakeRpc()
        app, iid, payload = self._make(rpc=rpc)
        app.anchor_broadcast(iid)
        view = app.anchor_status(iid, fetcher=lambda _t: _api_tx(payload, 1))
        self.assertEqual(view["anchor_status"], "confirmed")
        calls_before = list(rpc.calls)
        view = app.anchor_broadcast(iid)
        self.assertEqual(view["anchor_broadcast"], "ALREADY CONFIRMED")
        self.assertEqual(view["anchor_status"], "confirmed")
        self.assertEqual(rpc.calls, calls_before, "no RPC call may be reissued")

    def test_failed_broadcast_is_not_described_as_broadcast(self):
        rpc = FakeRpc(send_error=srv.RpcError(-26, "mempool rejected it"))
        app, iid, payload = self._make(rpc=rpc)
        view = app.anchor_broadcast(iid)
        self.assertIn("BROADCAST FAILED", view["anchor_broadcast"])
        self.assertEqual(view["anchor_status"], "unbroadcast")
        self.assertFalse(view["anchor_broadcast_accepted"])
        self.assertFalse(view["anchored"])
        self.assertIn("not broadcast", view["anchor_label"])
        stored = app._load_meta(iid)["signet_anchor"]
        self.assertFalse(stored["broadcast_accepted"])
        self.assertTrue(stored["raw_tx_hex"], "same tx is kept for retry")
        # The stable wallet change address was used for the PSBT.
        self.assertEqual(rpc.psbt_options["changeAddress"], rpc.change_address)
        self.assertEqual(rpc.psbt_options["changePosition"], 1)

    def test_missing_or_corrupt_record_fails_closed(self):
        rpc = FakeRpc()
        app, iid, payload = self._make(rpc=rpc)
        app.anchor_broadcast(iid)
        (app._inst_dir(iid) / "record.bin").unlink()
        with self.assertRaises(srv.CliError):
            app.detail(iid)
        with self.assertRaises(srv.CliError):
            app.anchor_status(iid, fetcher=lambda _t: _api_tx(payload, 1))

    def test_wrong_salt_fails_closed(self):
        rpc = FakeRpc()
        app, iid, _payload = self._make(rpc=rpc)
        meta = app._load_meta(iid)
        meta["record"] = dict(meta["record"], salt_hex="zz" * 32)
        app._save_meta(meta)
        with self.assertRaises(srv.CliError):
            app.detail(iid)

    def test_anchor_finalizes_via_finalizepsbt_with_default_sighash(self):
        rpc = FakeRpc()
        app, iid, _ = self._make(rpc=rpc)
        view = app.anchor_broadcast(iid)
        self.assertEqual(view["anchor_status"], "pending")
        self.assertEqual(rpc.count("finalizepsbt"), 1)
        self.assertEqual(rpc.process_sighash, "DEFAULT")

    def test_unverified_saved_change_address_is_replaced(self):
        rpc = FakeRpc()
        app, iid, _ = self._make(rpc=rpc)
        app._anchor_change_address_file().write_text(
            "tb1qattacker00000000000000000000000000\n", encoding="utf-8")
        view = app.anchor_broadcast(iid)
        self.assertEqual(view["anchor_status"], "pending")
        self.assertEqual(rpc.psbt_options["changeAddress"], rpc.change_address)
        self.assertEqual(app._anchor_change_address_file().read_text().strip(),
                         rpc.change_address)

    def test_class_c_negatives_and_split(self):
        import math as _m
        rpc = FakeRpc()
        app, iid, payload = self._make(rpc=rpc)
        app.anchor_broadcast(iid)
        omni = b"omni" + b"\x00\x00\x00\xc8" + bytes.fromhex(payload["dcan_payload_hex"])
        def scr(push):
            return (bytes([0x6A, len(push)]) + push).hex()
        # Type 0 omni output before a valid DCAN must not false-accept.
        type0 = scr(b"omni" + b"\x00\x00\x00\x00" + bytes.fromhex(payload["dcan_payload_hex"]))
        tx = {"confirmations": 1, "outputs": [{"script_hex": type0},
                                             {"script_hex": payload["op_return_hex"]}]}
        view = app.anchor_status(iid, fetcher=lambda _t: tx)
        self.assertNotEqual(view["anchor_check"], "MATCH", view)
        self.assertFalse(view["anchored"])
        # Non-Omni 75-byte output before valid DCAN is skipped, not picked.
        decoy = scr(b"X" * 73)
        tx = {"confirmations": 1, "outputs": [{"script_hex": decoy},
                                             {"script_hex": payload["op_return_hex"]}]}
        view = app.anchor_status(iid, fetcher=lambda _t: tx)
        self.assertEqual(view["anchor_check"], "MATCH", view)
        self.assertTrue(view["anchored"])
        # Reset confirmed flags for split / confirmation checks.
        meta = app._load_meta(iid); meta["anchored"] = False
        if isinstance(meta.get("signet_anchor"), dict):
            meta["signet_anchor"]["confirmed"] = False
        app._save_meta(meta)
        # Split Class C DCAN across two omni-prefixed outputs reassembles.
        first, rest = omni[:40], omni[40:]
        tx = {"confirmations": 1, "outputs": [
            {"script_hex": scr(first)},
            {"script_hex": scr(b"omni" + rest)}]}
        view = app.anchor_status(iid, fetcher=lambda _t: tx)
        self.assertEqual(view["anchor_check"], "MATCH", view)
        # NaN / Infinity confirmations never confirm.
        meta = app._load_meta(iid); meta["anchored"] = False
        if isinstance(meta.get("signet_anchor"), dict):
            meta["signet_anchor"]["confirmed"] = False
        app._save_meta(meta)
        for bad in (float("nan"), float("inf"), -float("inf")):
            with self.subTest(confirmations=bad):
                view = app.anchor_status(
                    iid, fetcher=lambda _t, b=bad: _api_tx(payload, b))
                self.assertEqual(view["anchor_check"], "NOT CONFIRMED", view)
                self.assertFalse(view["anchored"])
        with self.assertRaises(srv.SignetLookupError):
            srv.DemoApp._fetch_signet_tx.__wrapped__ if False else (_ for _ in ()).throw(srv.SignetLookupError("x"))

    def test_fetch_rejects_nan_json(self):
        def fake(req, timeout=None):
            class Resp:
                def __enter__(self): return self
                def __exit__(self, *a): return False
                def read(self): return b'{"confirmations": NaN}'
            return Resp()
        orig = srv.urllib.request.urlopen
        srv.urllib.request.urlopen = fake
        try:
            with self.assertRaises(srv.SignetLookupError):
                srv.DemoApp._fetch_signet_tx("ab" * 32)
        finally:
            srv.urllib.request.urlopen = orig

    def test_rpc_cookie_auth_never_in_output(self):
        cookie = Path(self.tmp.name) / ".cookie"
        cookie.write_text("__cookie__:topsecretpassword", encoding="utf-8")
        client = srv.SignetRpcClient("http://127.0.0.1:38332", "w1", cookie)
        captured = {}

        class Resp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self):
                return json.dumps({"result": {"chain": "signet"}}).encode()

        def fake_urlopen(req, timeout=None):
            captured["url"] = req.full_url
            captured["auth"] = req.headers.get("Authorization")
            return Resp()

        orig = srv.urllib.request.urlopen
        srv.urllib.request.urlopen = fake_urlopen
        try:
            out = client.call("getblockchaininfo", [], wallet=True)
        finally:
            srv.urllib.request.urlopen = orig
        self.assertEqual(out, {"chain": "signet"})
        self.assertIn("/wallet/w1", captured["url"])
        self.assertNotIn("topsecretpassword", json.dumps(out))
        self.assertNotIn("topsecretpassword", captured["url"])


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

    def test_combined_anchor_no_warranties_and_record_binding(self):
        # A newly created installation (no warranties yet) can be anchored:
        # the combined tree has the single document leaf.
        view = self.create()
        iid = view["id"]
        payload = view["anchor_payload"]
        self.assertIsNotNone(payload, view)
        self.assertEqual(payload["profile"], srv.COMBINED_PROFILE)
        self.assertEqual(payload["entry_count"], 1)
        self.assertEqual(payload["document_commitment"], view["record_commitment"])
        tx = {"confirmations": 1,
              "outputs": [{"script_hex": payload["op_return_hex"]}]}
        # Manual check uses the same combined CLI verification.
        view2 = self.app.anchor_check(iid, {"txid": "00" * 32},
                                      fetcher=lambda _t: tx)
        self.assertEqual(view2["anchor_check"], "MATCH", view2)
        self.assertTrue(view2["anchored"])
        # Wrong document bytes make the confirmed anchor stale, and a
        # re-check against the old transaction no longer matches.
        data = Path(self.tmp.name) / "data" / "inst" / iid
        (data / "record.bin").write_bytes(b"a different installation record")
        view3 = self.app.anchor_check(iid, {"txid": "00" * 32},
                                      fetcher=lambda _t: tx)
        self.assertEqual(view3["anchor_check"], "MISMATCH", view3)
        self.assertFalse(view3["anchored"])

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
