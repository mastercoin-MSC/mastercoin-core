#!/usr/bin/env python3
"""Unit and live HTTP smoke tests for contrib/mastercoin/signet-maker (#916)."""

from __future__ import annotations

import http.client
import http.server
import json
import os
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock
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
            xmr_claim_dest=STAGENET_STD_ADDR,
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
            xmr_claim_dest=STAGENET_STD_ADDR,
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
                xmr_claim_dest=STAGENET_STD_ADDR,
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

    def test_b2_swap_routes_gated_after_runtime_chain_failure(self) -> None:
        cfg = sms.MakerBotConfig(
            listen_host="127.0.0.1", listen_port=0, upstream_host="127.0.0.1",
            upstream_port=self.up_port, btc_rpc=f"127.0.0.1:{self.btc_port}",
            xmr_rpc=f"127.0.0.1:{self.xmr_port}", journal_dir=self.tmpdir.name,
            xmr_claim_dest=STAGENET_STD_ADDR, rate_limit_rpm=100,
            write_rate_limit_rpm=100, poll_rate_limit_rpm=100,
            watchtower_enabled=False, external_upstream=True,
        )
        self.svc = sms.SignetMakerService(cfg)
        _, listen_port = self.svc.start()
        self.assertEqual(_http_req(listen_port, "GET", "/swap/quote")[0], 200)
        self.svc._apply_chain_health_failure(sms.GuardrailError("RPC connection failed"))
        self.assertEqual(_http_req(listen_port, "GET", "/swap/quote")[0], 503)
        self.assertEqual(_http_req(listen_port, "POST", "/swap/propose", body=b"{}")[0], 503)
        code, _, snap = _http_req(listen_port, "GET", "/status")
        self.assertEqual(code, 503)
        self.assertIsNone(snap["guardrails"]["btc_chain_verified"])

    def test_b5_methods_headers_and_body_framing(self) -> None:
        cfg = sms.MakerBotConfig(
            listen_host="127.0.0.1", listen_port=0, upstream_host="127.0.0.1",
            upstream_port=self.up_port, btc_rpc=f"127.0.0.1:{self.btc_port}",
            xmr_rpc=f"127.0.0.1:{self.xmr_port}", journal_dir=self.tmpdir.name,
            xmr_claim_dest=STAGENET_STD_ADDR, rate_limit_rpm=100,
            write_rate_limit_rpm=1, poll_rate_limit_rpm=100,
            trust_cf_headers=True, watchtower_enabled=False, external_upstream=True,
        )
        self.svc = sms.SignetMakerService(cfg)
        _, listen_port = self.svc.start()

        def raw(method: str, headers: list, body: bytes = b"") -> tuple:
            conn = http.client.HTTPConnection("127.0.0.1", listen_port, timeout=5.0)
            conn.putrequest(method, "/swap/propose")
            for k, v in headers:
                conn.putheader(k, v)
            conn.endheaders(body or None)
            resp = conn.getresponse()
            data = resp.read()
            hdrs = {k.lower(): v for k, v in resp.getheaders()}
            conn.close()
            return resp.status, hdrs, data

        code, hdrs, _ = raw("HEAD", [])
        self.assertEqual(code, 405)
        self.assertNotIn("python", (hdrs.get("server") or "").lower())
        self.assertNotIn("basehttp", (hdrs.get("server") or "").lower())
        self.assertEqual(_http_req(listen_port, "OPTIONS", "/swap/propose")[0], 405)
        self.assertEqual(_http_req(listen_port, "PATCH", "/swap/propose")[0], 405)
        # Chunked framing must not bypass 413/body handling.
        code, _, _ = raw("POST", [("Transfer-Encoding", "chunked")], b"0\r\n\r\n")
        self.assertEqual(code, 400)
        # Duplicate Content-Length -> 400; missing -> 411.
        code, _, _ = raw("POST", [("Content-Length", "2"), ("Content-Length", "2")], b"{}")
        self.assertEqual(code, 400)
        code, _, _ = raw("POST", [("Content-Type", "application/json")])
        self.assertEqual(code, 411)
        # Invalid CF header falls back to peer IP: strict write limit is shared.
        bad = [("Content-Type", "application/json"), ("Content-Length", "2"), ("CF-Connecting-IP", "not-an-ip")]
        self.assertEqual(raw("POST", bad, b"{}")[0], 200)
        bad2 = [("Content-Type", "application/json"), ("Content-Length", "2"), ("CF-Connecting-IP", "also-bad")]
        self.assertEqual(raw("POST", bad2, b"{}")[0], 429)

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
            xmr_claim_dest=STAGENET_STD_ADDR,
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


class TestGate1Regressions(unittest.TestCase):
    # B-1: credentials must never reach public /status.
    def test_b1_userinfo_rejected_and_secrets_redacted(self) -> None:
        with self.assertRaises(sms.GuardrailError) as cm:
            sms.parse_host_port("http://user:topsecretpw@127.0.0.1:38332", "btc_rpc")
        self.assertNotIn("topsecretpw", str(cm.exception))
        cfg = sms.MakerBotConfig(btc_auth="u:btcpass123", xmr_auth="x:xmrpass123")
        out = sms.redact_credentials("fail u:btcpass123 x:xmrpass123 http://a:b@h:1", cfg)
        self.assertNotIn("btcpass123", out)
        self.assertNotIn("xmrpass123", out)
        state = sms.MakerBotState(cfg=cfg)
        state.last_chain_error = "leaked btcpass123"
        state.watchtower_last_error = "leaked xmrpass123"
        raw = json.dumps(state.status_snapshot()[1])
        self.assertNotIn("btcpass123", raw)
        self.assertNotIn("xmrpass123", raw)

    def test_b1_watchtower_timeout_and_stderr_are_coarse(self) -> None:
        cfg = sms.MakerBotConfig(btc_auth="u:btcpass123", xmr_auth="x:xmrpass123", xmr_claim_dest=STAGENET_STD_ADDR)
        state = sms.MakerBotState(cfg=cfg)
        cmd = ["wt", "--btc-auth", "u:btcpass123", "--xmr-auth", "x:xmrpass123"]
        with unittest.mock.patch.object(
            sms.subprocess, "run", side_effect=subprocess.TimeoutExpired(cmd, 30)
        ):
            self.assertIsNone(sms.run_watchtower_sweep_once(cfg, state))
        self.assertEqual(state.watchtower_last_error, "watchtower sweep timed out")
        done = subprocess.CompletedProcess(cmd, 1, stdout="", stderr="auth failed btcpass123 xmrpass123")
        with unittest.mock.patch.object(sms.subprocess, "run", return_value=done):
            self.assertIsNone(sms.run_watchtower_sweep_once(cfg, state))
        self.assertNotIn("btcpass123", state.watchtower_last_error or "")
        self.assertNotIn("xmrpass123", state.watchtower_last_error or "")

    # B-2 (unit part): runtime failure clears verification; mainnet is fatal.
    def test_b2_health_failure_clears_and_fatal_terminates(self) -> None:
        cfg = sms.MakerBotConfig(xmr_claim_dest=STAGENET_STD_ADDR)
        svc = sms.SignetMakerService(cfg)
        svc.state.btc_chain_verified = "signet"
        svc.state.xmr_network_verified = "stagenet"
        svc._apply_chain_health_failure(sms.GuardrailError("RPC connection failed"))
        self.assertIsNone(svc.state.btc_chain_verified)
        self.assertIsNone(svc.state.xmr_network_verified)
        self.assertFalse(svc.state.chain_health_ok())
        self.assertIsNone(svc.fatal_exit_code)

        class _Proc:
            killed = False
            def poll(self): return None
            def terminate(self): self.killed = True
        proc = _Proc()
        svc._upstream_proc = proc  # type: ignore[assignment]
        svc._apply_chain_health_failure(sms.GuardrailError("MAINNET REFUSED: chain='main'"))
        self.assertEqual(svc.fatal_exit_code, 2)
        self.assertTrue(proc.killed)

    # B-3: poll bucket lets an honest taker finish after locking XMR.
    def test_b3_poll_bucket_separate_from_strict_write(self) -> None:
        self.assertIn("/swap/propose", sms.STRICT_WRITE_PATHS)
        self.assertIn("/swap/fund_btc", sms.STRICT_WRITE_PATHS)
        for p in ("/swap/claim_presig", "/swap/refund_presig", "/swap/fund", "/swap/settle"):
            self.assertIn(p, sms.POLL_WRITE_PATHS)
        self.assertGreaterEqual(sms.MakerBotConfig().poll_rate_limit_rpm, 45)
        lim = sms.SlidingWindowRateLimiter(read_limit=30, write_limit=2, poll_write_limit=60, window_secs=60)
        self.assertTrue(lim.allow("1.2.3.4", bucket="write")[0])
        self.assertTrue(lim.allow("1.2.3.4", bucket="write")[0])
        self.assertFalse(lim.allow("1.2.3.4", bucket="write")[0])
        for _ in range(20):  # ~10 claim_presig polls must not 429
            self.assertTrue(lim.allow("1.2.3.4", bucket="poll")[0])

    # B-4: external watchtower off by default, settle timeout, claim dest required.
    def test_b4_defaults_and_claim_dest_requirement(self) -> None:
        self.assertFalse(sms.MakerBotConfig().watchtower_enabled)
        self.assertGreaterEqual(sms.MakerBotConfig().upstream_timeout_secs, 120.0)
        cfg2, _ = sms.parse_args([])
        self.assertFalse(cfg2.watchtower_enabled)
        with self.assertRaisesRegex(sms.GuardrailError, "xmr_claim_dest is required"):
            sms.validate_static_config(sms.MakerBotConfig())
        sms.validate_static_config(sms.MakerBotConfig(dry_run=True))  # check-only exempt
        sms.validate_static_config(sms.MakerBotConfig(xmr_claim_dest=STAGENET_STD_ADDR))

    # B-6: systemd ordering and deploy.sh safe env parsing.
    def test_b6_systemd_order_and_deploy_no_source(self) -> None:
        unit = (THIS_DIR / "public-signet-swap-maker.service").read_text(encoding="utf-8")
        self.assertNotIn("EnvironmentFile=-", unit)
        self.assertLess(unit.index("Environment=SIGNET_MAKER_BTC_NETWORK"), unit.index("EnvironmentFile=/etc"))
        deploy = (THIS_DIR / "deploy.sh").read_text(encoding="utf-8")
        self.assertNotIn('source "${ENV_FILE}"', deploy)
        self.assertIn("--env-file", deploy)
        env_ex = (THIS_DIR / "signet-maker.env.example").read_text(encoding="utf-8")
        self.assertIn("SIGNET_MAKER_TRUST_CF_HEADERS=false", env_ex)
        self.assertIn("SIGNET_MAKER_POLL_RATE_LIMIT_RPM=60", env_ex)
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "evil.env"
            marker = Path(td) / "pwned"
            p.write_text(f"SIGNET_MAKER_X=$(touch {marker})\nSIGNET_MAKER_Y=`touch {marker}`\n", encoding="utf-8")
            vals = sms.load_env_file(str(p))
            self.assertIn("$(", vals["SIGNET_MAKER_X"])  # literal, not executed
            self.assertFalse(marker.exists())

    def test_handler_setup_calls_super_before_connection(self) -> None:
        """Fails if setup() reads self.connection before super().setup()."""
        cfg = sms.MakerBotConfig(socket_timeout_secs=7.5, xmr_claim_dest=STAGENET_STD_ADDR)
        state = sms.MakerBotState(cfg=cfg)
        limiter = sms.SlidingWindowRateLimiter(read_limit=30, write_limit=6, window_secs=60)
        handler_cls = sms.make_handler(state, limiter)

        class _Sock:
            def __init__(self) -> None:
                self.timeout: Optional[float] = None

            def settimeout(self, value: float) -> None:
                self.timeout = value

            def makefile(self, *args: Any, **kwargs: Any) -> Any:
                import io

                return io.BytesIO()

        handler = handler_cls.__new__(handler_cls)
        handler.request = _Sock()
        handler.client_address = ("127.0.0.1", 9)
        handler.server = None
        handler.timeout = getattr(handler_cls, "timeout", None)
        handler.disable_nagle_algorithm = getattr(handler_cls, "disable_nagle_algorithm", False)
        handler_cls.setup(handler)
        self.assertIs(handler.connection, handler.request)
        self.assertEqual(handler.connection.timeout, 7.5)

    def test_parse_args_none_honors_env_file_from_sys_argv(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env_path = Path(td) / "maker.env"
            env_path.write_text("SIGNET_MAKER_LISTEN_PORT=19991\n", encoding="utf-8")
            old_argv = sys.argv
            old_port = os.environ.get("SIGNET_MAKER_LISTEN_PORT")
            try:
                os.environ.pop("SIGNET_MAKER_LISTEN_PORT", None)
                sys.argv = ["signet_maker_service.py", "--env-file", str(env_path)]
                cfg, check_only = sms.parse_args(None)
                self.assertFalse(check_only)
                self.assertEqual(cfg.listen_port, 19991)
            finally:
                sys.argv = old_argv
                if old_port is None:
                    os.environ.pop("SIGNET_MAKER_LISTEN_PORT", None)
                else:
                    os.environ["SIGNET_MAKER_LISTEN_PORT"] = old_port


if __name__ == "__main__":
    unittest.main()
