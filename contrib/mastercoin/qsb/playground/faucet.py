#!/usr/bin/env python3
"""Minimal HTTP faucet for the PQB signet playground (custom signet only).

Runs next to the producer node and pays from its "faucet" wallet through the
local mastercoin-cli. It binds to 127.0.0.1 by default; put it behind a reverse
proxy or a Cloudflare Tunnel to make it public. It never exposes node RPC.

  python3 faucet.py serve --cli "src/mastercoin-cli -datadir=... -conf=..." [--trust-cf-header]
  python3 faucet.py send  --cli "..." ADDRESS [HELPER_ADDRESS]

POST /claim  (JSON or form): {"address": "tb1...", "helper_address": "tb1..." (optional)}
GET  /health  -> {"ok": true, "chain": "signet", "blocks": N}
GET  /        -> a tiny HTML form

Signet coins have no value. Limits exist only to keep one person from draining
the playground: one claim per address and per client IP per window, and a daily cap.
"""

import argparse
import html
import json
import re
import shlex
import subprocess
import sys
import threading
import time
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

# Signet uses testnet-style addresses: bech32/bech32m "tb1..." or base58 m/n/2.
ADDRESS_RE = re.compile(r"^(tb1[02-9ac-hj-np-z]{8,87}|[mn2][1-9A-HJ-NP-Za-km-z]{25,34})$")
DENY_RPCS = {"dumpprivkey", "dumpwallet", "backupwallet", "listdescriptors", "importprivkey", "sethdseed"}


class FaucetError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
        self.message = message


def is_plausible_address(addr):
    return isinstance(addr, str) and bool(ADDRESS_RE.match(addr))


class RateLimiter:
    """Remembers claims per key (address or IP) for window_s seconds, plus a rolling daily total."""

    def __init__(self, window_s, daily_cap, state_path=None, clock=time.time):
        self.window_s = window_s
        self.daily_cap = Decimal(str(daily_cap))
        self.state_path = Path(state_path) if state_path else None
        self.clock = clock
        self.lock = threading.Lock()
        self.seen = {}
        self.paid = []  # (timestamp, amount-string)
        self._load()

    def _load(self):
        if self.state_path and self.state_path.exists():
            try:
                data = json.loads(self.state_path.read_text())
                self.seen = {k: float(v) for k, v in data.get("seen", {}).items()}
                self.paid = [(float(t), str(a)) for t, a in data.get("paid", [])]
            except (ValueError, OSError):
                self.seen, self.paid = {}, []

    def _save(self):
        if self.state_path:
            tmp = self.state_path.with_suffix(".tmp")
            tmp.write_text(json.dumps({"seen": self.seen, "paid": self.paid}))
            tmp.replace(self.state_path)

    def _prune(self, now):
        self.seen = {k: t for k, t in self.seen.items() if now - t < self.window_s}
        self.paid = [(t, a) for t, a in self.paid if now - t < 86400]

    def check_and_reserve(self, keys, amount):
        amount = Decimal(str(amount))
        with self.lock:
            now = self.clock()
            self._prune(now)
            for k in keys:
                if k in self.seen:
                    wait = int(self.window_s - (now - self.seen[k]))
                    raise FaucetError(429, f"already claimed recently; try again in about {max(wait, 1) // 60 + 1} min")
            total = sum((Decimal(a) for _, a in self.paid), Decimal(0))
            if total + amount > self.daily_cap:
                raise FaucetError(429, "faucet daily cap reached; try again tomorrow")
            for k in keys:
                self.seen[k] = now
            self.paid.append((now, str(amount)))
            self._save()

    def release(self, keys, amount):
        """Undo a reservation when the payment itself failed."""
        with self.lock:
            for k in keys:
                self.seen.pop(k, None)
            for i in range(len(self.paid) - 1, -1, -1):
                if self.paid[i][1] == str(Decimal(str(amount))):
                    del self.paid[i]
                    break
            self._save()


class Node:
    """Thin wrapper over the local mastercoin-cli. Only the RPCs the faucet needs."""

    def __init__(self, cli, wallet="faucet", runner=None):
        self.base = shlex.split(cli)
        self.wallet = wallet
        self.runner = runner or self._run

    @staticmethod
    def _run(argv):
        out = subprocess.run(argv, capture_output=True, text=True, timeout=60)
        if out.returncode != 0:
            raise FaucetError(502, "node error: " + (out.stderr.strip().splitlines() or ["unknown"])[-1][:200])
        return out.stdout.strip()

    def call(self, *args, wallet=False):
        if any(a in DENY_RPCS for a in args):
            raise FaucetError(500, "refused key-handling RPC")
        argv = list(self.base) + ([f"-rpcwallet={self.wallet}"] if wallet else []) + list(args)
        return self.runner(argv)

    def chain_info(self):
        return json.loads(self.call("getblockchaininfo"))

    def validate(self, addr):
        return bool(json.loads(self.call("validateaddress", addr)).get("isvalid"))

    def pay(self, outputs):
        return self.call("sendmany", "", json.dumps({a: str(v) for a, v in outputs.items()}), wallet=True)


class Faucet:
    def __init__(self, node, limiter, amount, helper_amount):
        self.node = node
        self.limiter = limiter
        self.amount = Decimal(str(amount))
        self.helper_amount = Decimal(str(helper_amount))

    def assert_signet(self):
        info = self.node.chain_info()
        if info.get("chain") != "signet":
            raise SystemExit(f"refusing to run: node chain is {info.get('chain')!r}, not 'signet'")
        return info

    def claim(self, address, helper_address=None, client_ip=None):
        address = (address or "").strip()
        helper_address = (helper_address or "").strip() or None
        if not is_plausible_address(address):
            raise FaucetError(400, "address does not look like a signet address (tb1..., m..., n... or 2...)")
        if helper_address is not None:
            if not is_plausible_address(helper_address):
                raise FaucetError(400, "helper_address does not look like a signet address")
            if helper_address == address:
                raise FaucetError(400, "helper_address must differ from address")
        for a in filter(None, (address, helper_address)):
            if not self.node.validate(a):
                raise FaucetError(400, f"{a} is not valid on this signet")
        outputs = {address: self.amount}
        if helper_address:
            outputs[helper_address] = self.helper_amount
        total = sum(outputs.values(), Decimal(0))
        keys = ["addr:" + a for a in outputs] + (["ip:" + client_ip] if client_ip else [])
        self.limiter.check_and_reserve(keys, total)
        try:
            txid = self.node.pay(outputs)
        except Exception:
            self.limiter.release(keys, total)
            raise
        return {"txid": txid, "outputs": {a: str(v) for a, v in outputs.items()}}


FORM = """<!doctype html><meta charset="utf-8"><title>PQB signet playground faucet</title>
<h1>PQB signet playground faucet</h1>
<p>Signet coins only. They have no value. One claim per address and per visitor per day.</p>
<form method="post" action="/claim">
<p><label>Address <input name="address" size="64" required></label></p>
<p><label>Second address for the QSB helper input (optional) <input name="helper_address" size="64"></label></p>
<p><button>Send signet coins</button></p></form>
<p>Walkthrough: doc/mastercoin/PQB-PLAYGROUND.md in mastercoin-MSC/mastercoin-core.</p>"""


def make_handler(faucet, trust_cf_header):
    class Handler(BaseHTTPRequestHandler):
        server_version = "pqb-faucet/1"

        def log_message(self, fmt, *args):  # keep logs free of request bodies
            sys.stderr.write("%s %s\n" % (self.log_date_time_string(), fmt % args))

        def _client_ip(self):
            if trust_cf_header and self.headers.get("CF-Connecting-IP"):
                return self.headers["CF-Connecting-IP"].strip()[:64]
            return self.client_address[0]

        def _send(self, status, body, ctype="application/json"):
            data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path == "/health":
                try:
                    info = faucet.node.chain_info()
                    self._send(200, {"ok": info.get("chain") == "signet", "chain": info.get("chain"), "blocks": info.get("blocks")})
                except FaucetError as e:
                    self._send(e.status, {"ok": False, "error": e.message})
            elif self.path in ("/", "/index.html"):
                self._send(200, FORM, "text/html; charset=utf-8")
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self):
            if self.path != "/claim":
                return self._send(404, {"error": "not found"})
            length = int(self.headers.get("Content-Length") or 0)
            if length > 4096:
                return self._send(413, {"error": "request too large"})
            raw = self.rfile.read(length).decode("utf-8", "replace")
            if (self.headers.get("Content-Type") or "").startswith("application/json"):
                try:
                    body = json.loads(raw or "{}")
                except ValueError:
                    return self._send(400, {"error": "bad JSON"})
            else:
                body = {k: v[0] for k, v in parse_qs(raw).items()}
            try:
                res = faucet.claim(body.get("address"), body.get("helper_address"), self._client_ip())
                if "json" in (self.headers.get("Accept") or "") or (self.headers.get("Content-Type") or "").startswith("application/json"):
                    self._send(200, res)
                else:
                    self._send(200, f"<p>Sent. txid <code>{html.escape(res['txid'])}</code></p>", "text/html; charset=utf-8")
            except FaucetError as e:
                self._send(e.status, {"error": e.message})

    return Handler


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--cli", required=True, help="mastercoin-cli command prefix for the producer node (no -rpcwallet)")
    p.add_argument("--wallet", default="faucet")
    p.add_argument("--amount", default="0.003", help="sBTC to the main address (default 0.003)")
    p.add_argument("--helper-amount", default="0.0005", help="sBTC to the optional helper address")
    p.add_argument("--window-hours", type=float, default=24.0)
    p.add_argument("--daily-cap", default="2.0", help="max sBTC paid per rolling 24h")
    p.add_argument("--state", default=None, help="JSON file to persist rate-limit state")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve")
    s.add_argument("--bind", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8124)
    s.add_argument("--trust-cf-header", action="store_true", help="use CF-Connecting-IP for per-visitor limits (only behind Cloudflare)")
    c = sub.add_parser("send")
    c.add_argument("address")
    c.add_argument("helper_address", nargs="?")
    args = p.parse_args(argv)

    if Decimal(args.amount) <= 0 or Decimal(args.amount) > Decimal("0.05"):
        raise SystemExit("--amount must be in (0, 0.05]")
    node = Node(args.cli, args.wallet)
    limiter = RateLimiter(args.window_hours * 3600, args.daily_cap, args.state)
    faucet = Faucet(node, limiter, args.amount, args.helper_amount)
    info = faucet.assert_signet()
    if args.cmd == "send":
        try:
            print(json.dumps(faucet.claim(args.address, args.helper_address), indent=1))
        except FaucetError as e:
            raise SystemExit(f"error: {e.message}")
        return
    if args.bind not in ("127.0.0.1", "::1", "localhost"):
        print("warning: binding beyond loopback; prefer a tunnel or reverse proxy in front", file=sys.stderr)
    srv = ThreadingHTTPServer((args.bind, args.port), make_handler(faucet, args.trust_cf_header))
    print(f"faucet on http://{args.bind}:{args.port} (signet height {info.get('blocks')})", file=sys.stderr)
    srv.serve_forever()


if __name__ == "__main__":
    main()
