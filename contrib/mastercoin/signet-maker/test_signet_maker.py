#!/usr/bin/env python3
"""Unit and live HTTP smoke tests for contrib/mastercoin/signet-maker (#916)."""

from __future__ import annotations

import http.client
import http.server
import json
import os
import socketserver
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

THIS_DIR = Path(__file__).resolve().parent
if str(THIS_DIR) not in sys.path:
    sys.path.insert(0, str(THIS_DIR))

import signet_maker_service as sms  # noqa: E402

# Valid 95-char base58 Monero addresses (synthetic test fixtures, zero real funds).
STAGENET_STD_ADDR = "5" + "A" * 94
STAGENET_SUB_ADDR = "7" + "B" * 94
MAINNET_STD_ADDR = "4" + "A" * 94
MAINNET_SUB_ADDR = "8" + "B" * 94
TESTNET_STD_ADDR = "9" + "C" * 94


class _ThreadingServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _start_mock_server(
    handler_cls: type[http.server.BaseHTTPRequestHandler],
) -> Tuple[_ThreadingServer, int]:
    srv = _ThreadingServer(("127.0.0.1", 0), handler_cls)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
    t.start()
    return srv, port


def _make_btc_rpc_handler(chain: str, blocks: int = 234_567) -> type[http.server.BaseHTTPRequestHandler]:
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            pass

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            req = json.loads(raw.decode("utf-8"))
            if req.get("method") == "getblockchaininfo":
                body = json.dumps(
                    {"result": {"chain": chain, "blocks": blocks}, "error": None, "id": req.get("id")}
                ).encode("utf-8")
            else:
                body = json.dumps({"result": None, "error": "unknown method"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return Handler


def _make_xmr_rpc_handler(
    address: str, height: int = 1_789_012
) -> type[http.server.BaseHTTPRequestHandler]:
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            pass

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            req = json.loads(raw.decode("utf-8"))
            method = req.get("method")
            if method == "get_address":
                res = {"address": address}
            elif method == "get_height":
                res = {"height": height}
            else:
                res = {}
            body = json.dumps({"jsonrpc": "2.0", "id": req.get("id"), "result": res}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return Handler


def _make_upstream_maker_handler(quote_override: Optional[Dict[str, Any]] = None) -> type[http.server.BaseHTTPRequestHandler]:
    default_quote = {
        "asset_mode": "l1_btc",
        "maker_internal_xonly": "11" * 32,
        "maker_refund_xonly": "22" * 32,
        "maker_xmr_spend_pk": "33" * 32,
        "maker_xmr_view_pk": "44" * 32,
        "btc_network": "signet",
        "xmr_network": "stagenet",
        "btc_amount_sats": 100_000,
        "xmr_amount_piconero": 500_000_000_000,
        "csv_refund_blocks": 144,
        "context": "mastercoin-swap:stage-d:v1",
        "protocol_fee_msc": 0,
    }
    quote_data = dict(default_quote)
    if quote_override:
        quote_data.update(quote_override)

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            pass

        def _reply(self, code: int, obj: Dict[str, Any]) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/swap/quote":
                self._reply(200, quote_data)
            elif self.path.startswith("/swap/status/"):
                self._reply(200, {"status": "proposed", "swap_id": self.path.rsplit("/", 1)[-1]})
            else:
                self._reply(404, {"error": "unknown upstream route"})

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            if self.path == "/swap/propose":
                self._reply(200, {"status": "proposed", "swap_id": "aa" * 32})
            else:
                self._reply(404, {"error": "unknown upstream post"})

    return Handler


def _http_req(
    port: int,
    method: str,
    path: str,
    body: Optional[bytes] = None,
    headers: Optional[Dict[str, str]] = None,
) -> Tuple[int, Dict[str, str], Dict[str, Any]]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    hdrs = dict(headers or {})
    if body is not None:
        hdrs.setdefault("Content-Type", "application/json")
        hdrs["Content-Length"] = str(len(body))
    conn.request(method, path, body=body, headers=hdrs)
    resp = conn.getresponse()
    raw = resp.read()
    resp_headers = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, resp_headers, json.loads(raw.decode("utf-8"))


class TestMainnetRefusalGuardrails(unittest.TestCase):
    def test_static_config_refuses_mainnet_networks_and_ports(self) -> None:
        with self.assertRaisesRegex(sms.GuardrailError, "MAINNET/NON-SIGNET REFUSED"):
            sms.validate_static_config(sms.MakerBotConfig(btc_network="mainnet"))

        with self.assertRaisesRegex(sms.GuardrailError, "MAINNET/NON-SIGNET REFUSED"):
            sms.validate_static_config(sms.MakerBotConfig(btc_network="regtest"))

        with self.assertRaisesRegex(sms.GuardrailError, "MAINNET/NON-STAGENET REFUSED"):
            sms.validate_static_config(sms.MakerBotConfig(xmr_network="mainnet"))

        with self.assertRaisesRegex(sms.GuardrailError, "MAINNET REFUSED.*8332"):
            sms.validate_static_config(sms.MakerBotConfig(btc_rpc="127.0.0.1:8332"))

        for port in (18081, 18082, 18083):
            with self.assertRaisesRegex(sms.GuardrailError, "MAINNET REFUSED"):
                sms.validate_static_config(sms.MakerBotConfig(xmr_rpc=f"127.0.0.1:{port}"))

    def test_monero_address_guardrail_refuses_mainnet_and_testnet(self) -> None:
        self.assertEqual(sms.validate_monero_stagenet_address(STAGENET_STD_ADDR), STAGENET_STD_ADDR)
        self.assertEqual(sms.validate_monero_stagenet_address(STAGENET_SUB_ADDR), STAGENET_SUB_ADDR)

        with self.assertRaisesRegex(sms.GuardrailError, "MAINNET REFUSED"):
            sms.validate_monero_stagenet_address(MAINNET_STD_ADDR)

        with self.assertRaisesRegex(sms.GuardrailError, "MAINNET REFUSED"):
            sms.validate_monero_stagenet_address(MAINNET_SUB_ADDR)

        with self.assertRaisesRegex(sms.GuardrailError, "NON-STAGENET REFUSED"):
            sms.validate_monero_stagenet_address(TESTNET_STD_ADDR)

        with self.assertRaisesRegex(sms.GuardrailError, "MAINNET REFUSED"):
            sms.validate_static_config(sms.MakerBotConfig(xmr_claim_dest=MAINNET_STD_ADDR))

    def test_live_btc_rpc_refuses_mainnet_and_non_signet(self) -> None:
        for bad_chain, pattern in [
            ("main", "MAINNET REFUSED"),
            ("test", "NON-SIGNET REFUSED"),
            ("testnet4", "NON-SIGNET REFUSED"),
            ("regtest", "NON-SIGNET REFUSED"),
        ]:
            srv, port = _start_mock_server(_make_btc_rpc_handler(bad_chain))
            try:
                with self.assertRaisesRegex(sms.GuardrailError, pattern):
                    sms.verify_btc_signet_rpc(f"127.0.0.1:{port}")
            finally:
                srv.shutdown()
                srv.server_close()

        # Valid signet passes
        srv, port = _start_mock_server(_make_btc_rpc_handler("signet", blocks=300_000))
        try:
            res = sms.verify_btc_signet_rpc(f"127.0.0.1:{port}")
            self.assertEqual(res, {"chain": "signet", "blocks": 300_000})
        finally:
            srv.shutdown()
            srv.server_close()

    def test_live_xmr_rpc_refuses_mainnet_and_testnet(self) -> None:
        for bad_addr, pattern in [
            (MAINNET_STD_ADDR, "MAINNET REFUSED"),
            (MAINNET_SUB_ADDR, "MAINNET REFUSED"),
            (TESTNET_STD_ADDR, "NON-STAGENET REFUSED"),
        ]:
            srv, port = _start_mock_server(_make_xmr_rpc_handler(bad_addr))
            try:
                with self.assertRaisesRegex(sms.GuardrailError, pattern):
                    sms.verify_xmr_stagenet_rpc(f"127.0.0.1:{port}")
            finally:
                srv.shutdown()
                srv.server_close()

        # Valid stagenet passes
        srv, port = _start_mock_server(_make_xmr_rpc_handler(STAGENET_STD_ADDR, height=1_800_000))
        try:
            res = sms.verify_xmr_stagenet_rpc(f"127.0.0.1:{port}")
            self.assertEqual(res["network"], "stagenet")
            self.assertEqual(res["height"], 1_800_000)
            self.assertEqual(res["address_prefix"], "5")
        finally:
            srv.shutdown()
            srv.server_close()


class TestCapAndRateLimitGuardrails(unittest.TestCase):
    def test_static_cap_enforcement(self) -> None:
        with self.assertRaisesRegex(sms.GuardrailError, "CAP EXCEEDED.*btc_sats"):
            sms.validate_static_config(
                sms.MakerBotConfig(btc_sats=600_000, max_btc_sats=500_000)
            )
        with self.assertRaisesRegex(sms.GuardrailError, "CAP EXCEEDED.*xmr_piconero"):
            sms.validate_static_config(
                sms.MakerBotConfig(
                    xmr_piconero=3_000_000_000_000, max_xmr_piconero=2_000_000_000_000
                )
            )
        with self.assertRaisesRegex(sms.GuardrailError, "max_btc_sats"):
            sms.validate_static_config(
                sms.MakerBotConfig(max_btc_sats=sms.HARD_CEILING_BTC_SATS + 1)
            )
        with self.assertRaisesRegex(sms.GuardrailError, "max_xmr_piconero"):
            sms.validate_static_config(
                sms.MakerBotConfig(max_xmr_piconero=sms.HARD_CEILING_XMR_PICONERO + 1)
            )

    def test_sliding_window_rate_limiter(self) -> None:
        now = [100.0]
        limiter = sms.SlidingWindowRateLimiter(
            read_limit=3, write_limit=2, window_secs=60, clock=lambda: now[0]
        )
        # 3 reads allowed for IP A, 4th denied
        for _ in range(3):
            ok, retry = limiter.allow("203.0.113.10", is_write=False)
            self.assertTrue(ok)
            self.assertEqual(retry, 0)
        ok, retry = limiter.allow("203.0.113.10", is_write=False)
        self.assertFalse(ok)
        self.assertGreaterEqual(retry, 1)

        # Different IP still allowed
        ok, _ = limiter.allow("203.0.113.11", is_write=False)
        self.assertTrue(ok)

        # Write bucket independent (2 allowed, 3rd denied)
        self.assertTrue(limiter.allow("203.0.113.10", is_write=True)[0])
        self.assertTrue(limiter.allow("203.0.113.10", is_write=True)[0])
        self.assertFalse(limiter.allow("203.0.113.10", is_write=True)[0])

        # Advance past window -> allowed again
        now[0] += 61.0
        self.assertTrue(limiter.allow("203.0.113.10", is_write=False)[0])
        self.assertTrue(limiter.allow("203.0.113.10", is_write=True)[0])


class TestLiveProxyStatusAndWatchtowerSmoke(unittest.TestCase):
    def setUp(self) -> None:
        self.btc_srv, self.btc_port = _start_mock_server(_make_btc_rpc_handler("signet", 250_000))
        self.xmr_srv, self.xmr_port = _start_mock_server(
            _make_xmr_rpc_handler(STAGENET_STD_ADDR, 1_900_000)
        )
        self.up_srv, self.up_port = _start_mock_server(_make_upstream_maker_handler())
        self.tmpdir = tempfile.TemporaryDirectory()
        self.svc: Optional[sms.SignetMakerService] = None

    def tearDown(self) -> None:
        if self.svc is not None:
            self.svc.stop()
        self.up_srv.shutdown()
        self.up_srv.server_close()
        self.xmr_srv.shutdown()
        self.xmr_srv.server_close()
        self.btc_srv.shutdown()
        self.btc_srv.server_close()
        self.tmpdir.cleanup()

    def test_status_quote_rate_limit_and_maker_prefix(self) -> None:
        cfg = sms.MakerBotConfig(
            listen_host="127.0.0.1",
            listen_port=0,
            upstream_host="127.0.0.1",
            upstream_port=self.up_port,
            btc_rpc=f"127.0.0.1:{self.btc_port}",
            btc_auth="secret_btc_user:super_secret_btc_pass",
            xmr_rpc=f"127.0.0.1:{self.xmr_port}",
            xmr_auth="secret_xmr_user:super_secret_xmr_pass",
            journal_dir=self.tmpdir.name,
            rate_limit_rpm=5,
            write_rate_limit_rpm=2,
            trust_cf_headers=True,
            watchtower_enabled=False,
            external_upstream=True,
        )
        self.svc = sms.SignetMakerService(cfg)
        _, listen_port = self.svc.start()

        # 1. GET /status returns healthy 200 JSON with guardrails and NO secrets
        code, hdrs, body = _http_req(listen_port, "GET", "/status", headers={"CF-Connecting-IP": "198.51.100.1"})
        self.assertEqual(code, 200)
        self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
        self.assertEqual(body["status"], "ok")
        self.assertEqual(body["networks"], {"btc": "signet", "xmr": "stagenet"})
        self.assertTrue(body["guardrails"]["mainnet_refused"])
        self.assertEqual(body["guardrails"]["btc_chain_verified"], "signet")
        self.assertEqual(body["guardrails"]["xmr_network_verified"], "stagenet")
        self.assertEqual(body["chains"]["btc_height"], 250_000)
        self.assertEqual(body["chains"]["xmr_height"], 1_900_000)
        self.assertEqual(body["quote"]["protocol_fee_msc"], 0)
        raw_status = json.dumps(body)
        self.assertNotIn("super_secret_btc_pass", raw_status)
        self.assertNotIn("super_secret_xmr_pass", raw_status)

        # 2. /maker/status and /maker/swap/quote prefix routing works identically
        code, _, m_status = _http_req(listen_port, "GET", "/maker/status", headers={"CF-Connecting-IP": "198.51.100.2"})
        self.assertEqual(code, 200)
        self.assertEqual(m_status["status"], "ok")

        code, _, quote = _http_req(listen_port, "GET", "/maker/swap/quote", headers={"CF-Connecting-IP": "198.51.100.2"})
        self.assertEqual(code, 200)
        self.assertEqual(quote["btc_network"], "signet")
        self.assertEqual(quote["xmr_network"], "stagenet")
        self.assertEqual(quote["btc_amount_sats"], 100_000)

        # 3. Disallowed routes fail closed with 404
        code, _, err = _http_req(listen_port, "POST", "/swap/propose_shielded", body=b"{}", headers={"CF-Connecting-IP": "198.51.100.3"})
        self.assertEqual(code, 404)
        self.assertEqual(err["error"], "not_found")

        # 4. Write rate limit returns 429 + Retry-After on 3rd POST from same IP
        ip_writer = {"CF-Connecting-IP": "198.51.100.4"}
        self.assertEqual(_http_req(listen_port, "POST", "/swap/propose", body=b"{}", headers=ip_writer)[0], 200)
        self.assertEqual(_http_req(listen_port, "POST", "/swap/propose", body=b"{}", headers=ip_writer)[0], 200)
        code, hdrs, err = _http_req(listen_port, "POST", "/swap/propose", body=b"{}", headers=ip_writer)
        self.assertEqual(code, 429)
        self.assertEqual(err["error"], "rate_limit_exceeded")
        self.assertIn("retry-after", hdrs)

        # 5. Oversized POST body rejected with 413 (headers declare > max_body_bytes)
        conn = http.client.HTTPConnection("127.0.0.1", listen_port, timeout=5.0)
        conn.putrequest("POST", "/swap/propose")
        conn.putheader("Content-Type", "application/json")
        conn.putheader("Content-Length", str(cfg.max_body_bytes + 10))
        conn.putheader("CF-Connecting-IP", "198.51.100.5")
        conn.endheaders()
        resp = conn.getresponse()
        err = json.loads(resp.read().decode("utf-8"))
        conn.close()
        self.assertEqual(resp.status, 413)
        self.assertEqual(err["error"], "payload_too_large")

    def test_cf_header_ignored_when_untrusted(self) -> None:
        cfg = sms.MakerBotConfig(
            listen_host="127.0.0.1",
            listen_port=0,
            upstream_host="127.0.0.1",
            upstream_port=self.up_port,
            btc_rpc=f"127.0.0.1:{self.btc_port}",
            xmr_rpc=f"127.0.0.1:{self.xmr_port}",
            journal_dir=self.tmpdir.name,
            rate_limit_rpm=2,
            write_rate_limit_rpm=2,
            trust_cf_headers=False,
            watchtower_enabled=False,
            external_upstream=True,
        )
        self.svc = sms.SignetMakerService(cfg)
        _, listen_port = self.svc.start()

        # Spoofing distinct CF-Connecting-IP values must NOT bypass rate limit when trust_cf_headers=False
        self.assertEqual(_http_req(listen_port, "GET", "/status", headers={"CF-Connecting-IP": "1.1.1.1"})[0], 200)
        self.assertEqual(_http_req(listen_port, "GET", "/status", headers={"CF-Connecting-IP": "2.2.2.2"})[0], 200)
        code, _, err = _http_req(listen_port, "GET", "/status", headers={"CF-Connecting-IP": "3.3.3.3"})
        self.assertEqual(code, 429)
        self.assertEqual(err["error"], "rate_limit_exceeded")

    def test_cli_check_only_exit_codes(self) -> None:
        # Valid signet + stagenet returns 0
        rc_ok = sms.main(
            [
                "--check-only",
                "--btc-rpc",
                f"127.0.0.1:{self.btc_port}",
                "--xmr-rpc",
                f"127.0.0.1:{self.xmr_port}",
            ]
        )
        self.assertEqual(rc_ok, 0)

        # Mainnet BTC port returns 2 (GuardrailError)
        rc_bad = sms.main(
            [
                "--check-only",
                "--btc-rpc",
                "127.0.0.1:8332",
                "--xmr-rpc",
                f"127.0.0.1:{self.xmr_port}",
            ]
        )
        self.assertEqual(rc_bad, 2)

    def test_proxy_rejects_upstream_quote_exceeding_cap(self) -> None:
        # Upstream advertises 999_999 sats, exceeding max_btc_sats=500_000
        bad_up_srv, bad_up_port = _start_mock_server(
            _make_upstream_maker_handler({"btc_amount_sats": 999_999})
        )
        try:
            cfg = sms.MakerBotConfig(
                listen_host="127.0.0.1",
                listen_port=0,
                upstream_host="127.0.0.1",
                upstream_port=bad_up_port,
                btc_rpc=f"127.0.0.1:{self.btc_port}",
                xmr_rpc=f"127.0.0.1:{self.xmr_port}",
                journal_dir=self.tmpdir.name,
                max_btc_sats=500_000,
                watchtower_enabled=False,
                external_upstream=True,
            )
            self.svc = sms.SignetMakerService(cfg)
            _, listen_port = self.svc.start()

            code, _, err = _http_req(listen_port, "GET", "/swap/quote")
            self.assertEqual(code, 502)
            self.assertIn("quote_guardrail_rejected", err["error"])

            # /status reflects cap_rejections == 1 and upstream_alive == False
            code, _, snap = _http_req(listen_port, "GET", "/status")
            self.assertEqual(code, 503)
            self.assertEqual(snap["stats"]["cap_rejections"], 1)
        finally:
            bad_up_srv.shutdown()
            bad_up_srv.server_close()

    def test_watchtower_sweep_updates_status_report(self) -> None:
        # Create a tiny cross-platform python script acting as mock watchtower binary
        wt_script = Path(self.tmpdir.name) / "mock_wt.py"
        wt_script.write_text(
            'import json\nprint(json.dumps({"btc_height":250000,"total_records":2,'
            '"terminal_skipped":1,"claims_attempted":0,"refunds_triggered":1,'
            '"warnings_emitted":0,"errors":0}))\n',
            encoding="utf-8",
        )
        cfg = sms.MakerBotConfig(
            btc_rpc=f"127.0.0.1:{self.btc_port}",
            xmr_rpc=f"127.0.0.1:{self.xmr_port}",
            journal_dir=self.tmpdir.name,
            maker_bin=sys.executable,
            watchtower_enabled=True,
        )
        state = sms.MakerBotState(cfg=cfg)

        # Monkey-patch build_watchtower_once_cmd to invoke our mock script
        orig_builder = sms.build_watchtower_once_cmd
        sms.build_watchtower_once_cmd = lambda _c: [sys.executable, str(wt_script)]
        try:
            rep = sms.run_watchtower_sweep_once(cfg, state)
        finally:
            sms.build_watchtower_once_cmd = orig_builder

        self.assertIsNotNone(rep)
        assert rep is not None
        self.assertEqual(rep["refunds_triggered"], 1)
        _, snap = state.status_snapshot()
        self.assertEqual(snap["watchtower"]["last_report"]["total_records"], 2)
        self.assertIsNone(snap["watchtower"]["last_error"])
        self.assertIsNotNone(snap["watchtower"]["last_run_unix"])


if __name__ == "__main__":
    unittest.main()
