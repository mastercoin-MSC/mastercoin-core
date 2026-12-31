#!/usr/bin/env python3
"""Differential RPC harness: Omni Core 0.12.0.1 vs mastercoin-core (regtest).

Runs the SAME scenario on two independently launched regtest daemons
(upstream Omni Core v0.12.0.1 and mastercoin-core built from the PR head),
using identical deterministic private keys on both nodes so wallet-created
transactions should get identical txids. Every RPC result (and error) is
captured on both sides and compared field by field by `compare_call`.

Modes:
  --self-test   comparator unit tests only; needs no node, no sockets.
  (default)     live two-node comparison; needs --upstream-binary and
                --mastercoin-binary. Writes a JSON report and exits 1 on
                any difference not listed in the allowlist.

The deliberately injected-difference self-test (a mutated recorded
response must fail) proves the comparator is not vacuous.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import time
import urllib.request

# Fields that may legitimately differ in *value* while the shape must match.
# Txids should match with deterministic keys; if they ever do not, the
# harness records a `value` difference for them rather than hiding it.
VOLATILE_KEYS = {"confirmations", "blocktime", "time", "timereceived"}

AMOUNT_KEYS = {"balance", "reserved", "frozen", "amount", "amountremaining",
               "total", "value", "fee"}
DECIMAL_RE = re.compile(r"^-?\d+\.\d{8}$|^-?\d+$")


class RpcError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


class Rpc:
    def __init__(self, url):
        self.url = url
        self._id = 0

    def call(self, method, *args):
        self._id += 1
        payload = json.dumps({"jsonrpc": "1.0", "id": self._id,
                              "method": method, "params": list(args)}).encode()
        req = urllib.request.Request(self.url, data=payload,
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                body = json.loads(resp.read())
        except urllib.error.HTTPError as e:
            body = json.loads(e.read())
        if body.get("error"):
            raise RpcError(body["error"].get("code"), body["error"].get("message", ""))
        return body.get("result")


def type_name(v):
    if isinstance(v, bool):
        return "bool"
    if isinstance(v, int):
        return "int"
    if isinstance(v, float):
        return "float"
    if isinstance(v, str):
        return "str"
    if isinstance(v, list):
        return "list"
    if isinstance(v, dict):
        return "dict"
    if v is None:
        return "null"
    return type(v).__name__


def compare_values(path, a, b, diffs, rpc):
    if type_name(a) != type_name(b):
        diffs.append({"rpc": rpc, "kind": "value_type", "path": path,
                      "upstream": type_name(a), "mastercoin": type_name(b)})
        return
    if isinstance(a, dict):
        if set(a) != set(b):
            diffs.append({"rpc": rpc, "kind": "key_set", "path": path,
                          "upstream_only": sorted(set(a) - set(b)),
                          "mastercoin_only": sorted(set(b) - set(a))})
        for k in sorted(set(a) & set(b)):
            compare_values(f"{path}.{k}" if path else k, a[k], b[k], diffs, rpc)
        return
    if isinstance(a, list):
        if len(a) != len(b):
            diffs.append({"rpc": rpc, "kind": "value", "path": path,
                          "upstream": f"len={len(a)}", "mastercoin": f"len={len(b)}"})
        for i, (x, y) in enumerate(zip(a, b)):
            compare_values(f"{path}[{i}]", x, y, diffs, rpc)
        return
    key = path.rsplit(".", 1)[-1].split("[")[0]
    if key in AMOUNT_KEYS and isinstance(a, str):
        fa, fb = bool(DECIMAL_RE.match(a)), bool(DECIMAL_RE.match(b))
        if fa != fb:
            diffs.append({"rpc": rpc, "kind": "amount_format", "path": path,
                          "upstream": a, "mastercoin": b})
    if key in VOLATILE_KEYS:
        return
    if a != b:
        diffs.append({"rpc": rpc, "kind": "value", "path": path,
                      "upstream": a, "mastercoin": b})


def capture(rpc_client, method, *args):
    try:
        return {"ok": True, "result": rpc_client.call(method, *args)}
    except RpcError as e:
        return {"ok": False, "error_code": e.code, "error_message": e.message}
    except Exception as e:  # availability failure is a difference, never skipped
        return {"ok": False, "error_code": None, "error_message": f"unavailable: {e}"}


def compare_call(rpc, inputs, up, mc):
    """Compare one captured call from each node. Returns a list of diffs."""
    diffs = []
    if up["ok"] != mc["ok"]:
        diffs.append({"rpc": rpc, "kind": "availability", "inputs": inputs,
                      "upstream": up, "mastercoin": mc})
        return diffs
    if not up["ok"]:
        if up["error_code"] != mc["error_code"]:
            diffs.append({"rpc": rpc, "kind": "error_code", "inputs": inputs,
                          "upstream": up["error_code"], "mastercoin": mc["error_code"]})
        if up["error_message"] != mc["error_message"]:
            diffs.append({"rpc": rpc, "kind": "error_message", "inputs": inputs,
                          "upstream": up["error_message"],
                          "mastercoin": mc["error_message"]})
        return diffs
    if type_name(up["result"]) != type_name(mc["result"]):
        diffs.append({"rpc": rpc, "kind": "result_type", "inputs": inputs,
                      "upstream": type_name(up["result"]),
                      "mastercoin": type_name(mc["result"])})
        return diffs
    compare_values("", up["result"], mc["result"], diffs, rpc)
    for d in diffs:
        d.setdefault("inputs", inputs)
    return diffs


def load_allowlist(path):
    if not path or not os.path.exists(path):
        return []
    with open(path) as f:
        return json.load(f).get("allowlist", [])


def is_allowed(diff, allowlist):
    return any(diff["rpc"] == a["rpc"] and diff["kind"] == a["kind"]
               and a.get("path", diff.get("path", "")) == diff.get("path", "")
               for a in allowlist)


# Deterministic regtest keys (same WIF imported on both nodes -> same
# addresses -> identical wallet txids, given an identical UTXO history).
KEYS = [
    "cVpF924EspNh8KjYsfhgY96mmxvT6DgdWiTYMtMjuM74hJaU5psW",
    "cRGubQ19bYK36KLMvM3BZoWGAcvDj6Lp1XWZ2LWDcNkHXF8BHQ5t",
    "cVbG2hVbPvx5RTBAzEgtGrYZNJYDP7THcUX5eiRNQHRKFesiKjaB",
]


class Node:
    def __init__(self, binary, datadir, rpcport):
        self.proc = subprocess.Popen(
            [binary, f"-datadir={datadir}", "-regtest", "-server",
             f"-rpcport={rpcport}", "-rpcuser=u", "-rpcpassword=p",
             "-fallbackfee=0.0002", "-omniactivationallowsender=any",
             "-txindex=1", "-daemonwait"], stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL)
        self.rpc = Rpc(f"http://u:p@127.0.0.1:{rpcport}/")

    def wait_ready(self):
        for _ in range(120):
            try:
                self.rpc.call("getblockcount")
                return
            except Exception:
                time.sleep(0.5)
        raise RuntimeError("node did not start")

    def stop(self):
        try:
            self.rpc.call("stop")
        except Exception:
            pass


def run_scenario(node):
    """Execute the integrator scenario on one node; return captured calls."""
    calls = []

    def rec(method, *args):
        out = capture(node.rpc, method, *args)
        calls.append({"rpc": method, "inputs": [str(a) for a in args], "capture": out})
        return out

    node.rpc.call("createwallet", "w0")
    for wif in KEYS:
        try:
            node.rpc.call("importprivkey", wif, "", False)
        except RpcError:
            node.rpc.call("importprivkey", wif)
    try:
        addr = node.rpc.call("getaddressesbylabel", "")
    except Exception:
        addr = {}
    addresses = sorted(addr.keys()) if isinstance(addr, dict) else []
    if len(addresses) < 3:
        addresses = [node.rpc.call("getnewaddress") for _ in range(3)]
    issuer, alice, bob = addresses[0], addresses[1], addresses[2]
    node.rpc.call("generatetoaddress", 105, issuer)

    # Managed divisible property (id 3), grant, freeze lifecycle, plus an
    # indivisible fixed property (id 4), so reserved/frozen/divisibility
    # fields are all exercised.
    rec("omni_sendissuancemanaged", issuer, 1, 1, 0, "Cat", "Sub", "DivManaged", "", "")
    node.rpc.call("generatetoaddress", 1, issuer)
    rec("omni_sendgrant", issuer, alice, 3, "1000.00000000")
    node.rpc.call("generatetoaddress", 1, issuer)
    rec("omni_sendenablefreezing", issuer, 3)
    node.rpc.call("generatetoaddress", 1, issuer)
    rec("omni_sendfreeze", issuer, alice, 3, "100.00000000")
    node.rpc.call("generatetoaddress", 1, issuer)
    rec("omni_send", alice, bob, 3, "10.00000000")
    node.rpc.call("generatetoaddress", 1, issuer)
    funded = rec("omni_funded_send", alice, bob, 3, "5.00000000", issuer)
    node.rpc.call("generatetoaddress", 1, issuer)
    rec("omni_sendunfreeze", issuer, alice, 3, "100.00000000")
    node.rpc.call("generatetoaddress", 1, issuer)
    rec("omni_sendissuancefixed", issuer, 1, 1, 0, "Cat", "Sub", "IndivFixed", "", "", "500")
    node.rpc.call("generatetoaddress", 1, issuer)

    # Positive lookups (Bitfinex-style integrator surface).
    for method, args in [
        ("omni_getbalance", (alice, 3)),
        ("omni_getallbalancesforaddress", (alice,)),
        ("omni_getallbalancesforid", (3,)),
        ("omni_getwalletbalances", ()),
        ("omni_getproperty", (3,)),
        ("omni_getproperty", (4,)),
        ("omni_listproperties", ()),
        ("omni_listtransactions", ()),
        ("omni_listblocktransactions", (node.rpc.call("getblockcount"),)),
    ]:
        rec(method, *args)
    if funded["ok"]:
        rec("omni_gettransaction", funded["result"])

    # Real negative tests: each must produce a comparable error on both nodes.
    unknown_txid = "00" * 32
    for method, args in [
        ("omni_gettransaction", (unknown_txid,)),
        ("omni_getproperty", (0,)),
        ("omni_getproperty", (-1,)),
        ("omni_getproperty", (999999,)),
        ("omni_getproperty", (2147483647,)),
        ("omni_getbalance", (alice, 0)),
        ("omni_getbalance", (alice, 999999)),
        ("omni_getbalance", ("not-an-address", 3)),
        ("omni_send", (alice, bob, 3, "999999.00000000")),   # insufficient balance
        ("omni_send", (alice, "not-an-address", 3, "1.00000000")),
        ("omni_send", (alice, bob, 3, "0.00000000")),
        ("omni_send", (alice, bob, 3, "-1.00000000")),
        ("omni_getbalance", (alice, "three")),               # wrong arg type
        ("omni_getproperty", ("three",)),                    # wrong arg type
        ("omni_send", (alice, bob, 3, 10)),                  # wrong arg type (number)
    ]:
        rec(method, *args)
    # Non-Omni txid: a plain BTC send, then look it up as an Omni tx.
    plain = capture(node.rpc, "sendtoaddress", bob, 0.01)
    node.rpc.call("generatetoaddress", 1, issuer)
    if plain["ok"]:
        rec("omni_gettransaction", plain["result"])
    return calls


def self_test():
    failures = []

    def check(name, cond):
        if not cond:
            failures.append(name)
        print(f"{'PASS' if cond else 'FAIL'}: {name}")

    ok = lambda r: {"ok": True, "result": r}
    base = {"balance": "10.00000000", "reserved": "0.00000000", "frozen": "0.00000000"}
    check("identical responses produce no diff",
          compare_call("omni_getbalance", [], ok(dict(base)), ok(dict(base))) == [])
    mutated = dict(base, balance="999.00000000")
    check("injected difference (mutated balance) fails comparison",
          compare_call("omni_getbalance", [], ok(base), ok(mutated)) != [])
    check("missing key detected",
          compare_call("omni_getbalance", [], ok(base), ok({"balance": "1.0"})) != [])
    check("value-type difference detected",
          compare_call("omni_getbalance", [], ok(base),
                       ok(dict(base, balance=10))) != [])
    check("amount-format difference detected",
          compare_call("omni_getbalance", [], ok(base),
                       ok(dict(base, balance="10"))) != [])
    err = lambda c, m: {"ok": False, "error_code": c, "error_message": m}
    check("identical errors produce no diff",
          compare_call("omni_gettransaction", [], err(-5, "x"), err(-5, "x")) == [])
    check("error-code difference detected",
          compare_call("omni_gettransaction", [], err(-5, "x"), err(-1, "x")) != [])
    check("availability difference detected",
          compare_call("omni_getbalance", [], ok(base), err(-1, "down")) != [])
    print("SELF-TEST " + ("FAILED: " + ", ".join(failures) if failures else "PASSED"))
    return 1 if failures else 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--upstream-binary")
    ap.add_argument("--mastercoin-binary")
    ap.add_argument("--allowlist")
    ap.add_argument("--report", default="omni-rpc-differential-report.json")
    ap.add_argument("--workdir", default="omni-diff-work")
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    if not (args.upstream_binary and args.mastercoin_binary):
        print("NOT TESTED: live mode needs --upstream-binary and "
              "--mastercoin-binary (built Omni Core v0.12.0.1 + mastercoin-core)")
        return 2
    os.makedirs(args.workdir, exist_ok=True)
    nodes, all_diffs = [], []
    try:
        captured = {}
        for label, binary, port in [("upstream", args.upstream_binary, 29551),
                                    ("mastercoin", args.mastercoin_binary, 29552)]:
            dd = os.path.join(args.workdir, label)
            os.makedirs(dd, exist_ok=True)
            n = Node(binary, dd, port)
            nodes.append(n)
            n.wait_ready()
            captured[label] = run_scenario(n)
        up, mc = captured["upstream"], captured["mastercoin"]
        if len(up) != len(mc):
            all_diffs.append({"rpc": "<scenario>", "kind": "value",
                              "upstream": len(up), "mastercoin": len(mc)})
        allowlist = load_allowlist(args.allowlist)
        for a, b in zip(up, mc):
            for d in compare_call(a["rpc"], a["inputs"], a["capture"], b["capture"]):
                d["allowed"] = is_allowed(d, allowlist)
                all_diffs.append(d)
    finally:
        for n in nodes:
            n.stop()
    undocumented = [d for d in all_diffs if not d.get("allowed")]
    report = {"rpcs_compared": sorted({d["rpc"] for d in all_diffs} |
                                      {c["rpc"] for c in captured["upstream"]}),
              "differences": all_diffs, "undocumented": undocumented}
    with open(args.report, "w") as f:
        json.dump(report, f, indent=2, sort_keys=True)
    print(f"{len(all_diffs)} difference(s), {len(undocumented)} undocumented; "
          f"report: {args.report}")
    return 1 if undocumented else 0


if __name__ == "__main__":
    sys.exit(main())
