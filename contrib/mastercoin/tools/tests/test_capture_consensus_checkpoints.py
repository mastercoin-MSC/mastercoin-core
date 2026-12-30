"""Unit tests for contrib/mastercoin/capture-consensus-checkpoints.py (#448)."""

from __future__ import annotations

import importlib.util
import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[3] / "mastercoin" / "capture-consensus-checkpoints.py"
spec = importlib.util.spec_from_file_location("capture_consensus_checkpoints", SCRIPT)
cap = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cap)

H = {
    100: "a" * 64,
    101: "b" * 64,
    102: "c" * 64,
    103: "d" * 64,
}


class FakeNode:
    """Advances `step` Omni blocks every `interval` seconds, starting at `start`."""

    def __init__(self, start=98, step=1, warmup_calls=0, interval=0.15):
        import time
        self.start = start
        self.step = step
        self.warmup_calls = warmup_calls
        self.interval = interval
        self.t0 = time.monotonic()

    @property
    def block(self):
        import time
        return self.start + self.step * int((time.monotonic() - self.t0) / self.interval)

    def handle(self, method, params):
        if self.warmup_calls > 0:
            self.warmup_calls -= 1
            return {"error": {"code": -28, "message": "Loading block index..."}}
        if method == "omni_getinfo":
            return {"result": {"block": self.block}}
        if method == "omni_getcurrentconsensushash":
            cur = self.block
            return {"result": {"block": cur, "blockhash": f"{cur:064x}", "consensushash": H.get(cur, "e" * 64)}}
        if method == "omni_getmetadexhash":
            return {"result": {"metadexhash": "f" * 64}}
        if method == "omni_getbalanceshash":
            return {"result": {"balanceshash": str(params[0]) * 32}}
        if method == "getblockhash":
            return {"result": f"{params[0]:064x}"}
        return {"error": {"code": -32601, "message": "Method not found"}}


def serve(node):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            out = node.handle(body["method"], body.get("params", []))
            data = json.dumps(out).encode()
            self.send_response(500 if "error" in out else 200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class LogModeTest(unittest.TestCase):
    def write_log(self, text):
        fh = tempfile.NamedTemporaryFile("w", delete=False, suffix=".log")
        fh.write(text)
        fh.close()
        return fh.name

    def test_log_extracts_requested_heights(self):
        log = self.write_log(
            "2026-12-30T00:00:00Z Consensus hash for block 100: " + "A" * 64 + "\n"
            "2026-12-30T00:00:01Z Consensus hash for block 101: " + "b" * 64 + "\n"
            "Consensus hash for transaction abc: " + "9" * 64 + "\n"
        )
        with tempfile.TemporaryDirectory() as d:
            md = Path(d) / "t.md"
            js = Path(d) / "t.json"
            rc = cap.main(["log", "--debug-log", log, "--heights", "100,101", "--markdown", str(md), "--json", str(js)])
            self.assertEqual(rc, 0)
            text = md.read_text()
            self.assertIn("`" + "a" * 64 + "`", text)
            data = json.loads(js.read_text())
            self.assertEqual(data["results"]["101"]["consensushash"], "b" * 64)

    def test_missing_height_fails(self):
        log = self.write_log("Consensus hash for block 100: " + "a" * 64 + "\n")
        with tempfile.TemporaryDirectory() as d:
            js = Path(d) / "t.json"
            rc = cap.main(["log", "--debug-log", log, "--heights", "100,555", "--markdown", str(Path(d) / "m"), "--json", str(js)])
            self.assertEqual(rc, 1)
            self.assertEqual(json.loads(js.read_text())["results"]["555"]["status"], "missing")

    def test_conflicting_hashes_fail(self):
        log = self.write_log(
            "Consensus hash for block 100: " + "a" * 64 + "\n"
            "Consensus hash for block 100: " + "b" * 64 + "\n"
        )
        with tempfile.TemporaryDirectory() as d:
            rc = cap.main(["log", "--debug-log", log, "--heights", "100", "--markdown", str(Path(d) / "m")])
            self.assertEqual(rc, 1)

    def test_repeated_identical_hash_is_fine(self):
        log = self.write_log(
            "Consensus hash for block 100: " + "a" * 64 + "\n"
            "Consensus hash for block 100: " + "A" * 64 + "\n"
        )
        with tempfile.TemporaryDirectory() as d:
            rc = cap.main(["log", "--debug-log", log, "--heights", "100", "--markdown", str(Path(d) / "m")])
            self.assertEqual(rc, 0)


class FollowModeTest(unittest.TestCase):
    def run_follow(self, node, heights, extra=()):
        srv = serve(node)
        try:
            with tempfile.TemporaryDirectory() as d:
                js = Path(d) / "t.json"
                rc = cap.main(["follow", "--rpc-url", f"http://127.0.0.1:{srv.server_port}",
                               "--heights", heights, "--poll", "0.01", "--timeout", "20",
                               "--markdown", str(Path(d) / "m"), "--json", str(js), *extra])
                return rc, json.loads(js.read_text())["results"]
        finally:
            srv.shutdown()

    def test_captures_each_height_with_balances(self):
        rc, res = self.run_follow(FakeNode(start=98), "100,102", ["--balances", "1,31"])
        self.assertEqual(rc, 0)
        self.assertEqual(res["100"]["consensushash"], "a" * 64)
        self.assertEqual(res["102"]["consensushash"], "c" * 64)
        self.assertEqual(res["100"]["blockhash"], f"{100:064x}")
        self.assertEqual(res["102"]["balanceshash"]["31"], "31" * 32)

    def test_skipped_height_is_missed_not_guessed(self):
        rc, res = self.run_follow(FakeNode(start=98, step=2), "100,101")
        self.assertEqual(rc, 1)
        self.assertEqual(res["100"]["status"], "captured")
        self.assertEqual(res["101"]["status"], "missed")
        self.assertNotIn("consensushash", res["101"])

    def test_warmup_is_retried(self):
        rc, res = self.run_follow(FakeNode(start=90, warmup_calls=3, interval=1.0), "100")
        self.assertEqual(rc, 0)
        self.assertEqual(res["100"]["status"], "captured")

    def test_timeout_when_never_reached(self):
        srv = serve(FakeNode(start=10, step=0))
        try:
            with tempfile.TemporaryDirectory() as d:
                js = Path(d) / "t.json"
                rc = cap.main(["follow", "--rpc-url", f"http://127.0.0.1:{srv.server_port}",
                               "--heights", "100", "--poll", "0.01", "--timeout", "0.2",
                               "--markdown", str(Path(d) / "m"), "--json", str(js)])
                self.assertEqual(rc, 1)
                self.assertEqual(json.loads(js.read_text())["results"]["100"]["status"], "timeout")
        finally:
            srv.shutdown()


if __name__ == "__main__":
    unittest.main()
